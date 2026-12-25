//! Directory lookup of a computer object and validation of user input.
//!
//! Supported query formats:
//! * NetBIOS name: `WS01`, `kma-w0001` (up to 15 chars) - searched by
//!   `sAMAccountName=WS01$` and `cn=WS01`;
//! * FQDN: `ws01.company.ru` - searched by `dNSHostName`;
//! * IPv4/IPv6 address - first resolved to a name via reverse DNS lookup
//!   (Windows: `GetNameInfoW`), then searched as name/FQDN.
//!
//! All values are escaped before substitution into the filter
//! ([`crate::services::ldap::escape_filter_value`]) and additionally checked
//! against an allowed character set - protection against LDAP injection.

use std::net::IpAddr;

use ldap3::Scope;
use tracing::debug;

use crate::error::AppError;
use crate::services::ldap::{escape_filter_value, search, DirectoryCredentials, NormalizedEntry};

/// Parsed and validated search query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComputerQuery {
    /// Short name (NetBIOS): search by sAMAccountName/cn.
    NetBios(String),
    /// Fully qualified domain name: search by dNSHostName.
    Fqdn(String),
}

/// Async version for commands: reverse DNS (`GetNameInfoW`) is a blocking
/// call, so it goes to `spawn_blocking` instead of occupying an async worker.
pub async fn parse_query_async(raw: &str) -> Result<ComputerQuery, AppError> {
    let query = raw.trim();
    if let Ok(ip) = query.parse::<std::net::IpAddr>() {
        let name = tauri::async_runtime::spawn_blocking(move || reverse_dns(&ip))
            .await
            .map_err(|error| AppError::Internal(format!("обратный DNS: {error}")))??;
        debug!(ip = %ip, resolved = %name, "IP разрешён в имя обратным DNS");
        return classify_name(&name);
    }
    parse_query(raw)
}

/// Classifies and validates user input. An IP address is turned into a name
/// (reverse DNS) and then treated as a regular query.
pub fn parse_query(raw: &str) -> Result<ComputerQuery, AppError> {
    let query = raw.trim();
    if query.is_empty() {
        return Err(AppError::Validation(
            "Введите имя компьютера, FQDN или IP-адрес".into(),
        ));
    }
    if query.len() > 255 {
        return Err(AppError::Validation(
            "Запрос слишком длинный (максимум 255 символов)".into(),
        ));
    }

    if let Ok(ip) = query.parse::<IpAddr>() {
        let name = reverse_dns(&ip)?;
        debug!(ip = %ip, resolved = %name, "IP разрешён в имя обратным DNS");
        return classify_name(&name);
    }

    classify_name(query)
}

/// Trims the trailing FQDN dot and a possible `$` suffix (copy-paste from ADUC).
///
/// FQDN: labels of letters/digits/hyphens separated by dots. Four fully
/// numeric labels are a degenerate IPv4 (including invalid ones like
/// 10.0.0.256): rejected as a host name. NetBIOS name: A-Z, 0-9, hyphen
/// (AD also allows `_`, found in names of some object types), up to 15 chars.
fn classify_name(name: &str) -> Result<ComputerQuery, AppError> {
    let lower = name.to_ascii_lowercase();
    let lower = lower.trim_end_matches('.').trim_end_matches('$');
    if lower.is_empty() {
        return Err(AppError::Validation("Пустое имя компьютера".into()));
    }

    if lower.contains('.') {
        let numeric_quad = lower.split('.').count() == 4
            && lower
                .split('.')
                .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()));
        if numeric_quad {
            return Err(AppError::Validation(
                "Похоже на некорректный IPv4-адрес: октеты должны быть в диапазоне 0-255".into(),
            ));
        }
        let valid = lower.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
        if !valid {
            return Err(AppError::Validation(
                "Некорректное доменное имя: допускаются буквы, цифры, дефис и точки".into(),
            ));
        }
        return Ok(ComputerQuery::Fqdn(lower.to_string()));
    }

    let valid = lower.len() <= 15
        && lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid {
        return Err(AppError::Validation(
            "Некорректное имя компьютера: допускаются A-Z, 0-9, дефис (до 15 символов). \
             Для полных имён используйте FQDN (ws01.company.ru)."
                .into(),
        ));
    }
    Ok(ComputerQuery::NetBios(lower.to_string()))
}

/// Builds an LDAP filter for a computer search from a parsed query.
///
/// The filter is always restricted to objectClass/objectCategory=computer:
/// user or group objects with similar names must not appear in the results
/// (otherwise an attacker with LAPS read rights could try to read foreign
/// objects, and an engineer would see meaningless results). We additionally
/// search by the short name's cn: some machines have no dNSHostName set,
/// while their domain name is known.
pub fn build_filter(query: &ComputerQuery) -> String {
    match query {
        ComputerQuery::NetBios(name) => {
            let escaped = escape_filter_value(name);
            format!(
                "(&(objectCategory=computer)(objectClass=computer)(|(sAMAccountName={escaped}$)(cn={escaped})))"
            )
        }
        ComputerQuery::Fqdn(fqdn) => {
            let escaped = escape_filter_value(fqdn);
            let short = escape_filter_value(fqdn.split('.').next().unwrap_or(fqdn));
            format!(
                "(&(objectCategory=computer)(objectClass=computer)(|(dNSHostName={escaped})(cn={short})))"
            )
        }
    }
}

/// Performs the computer search; returns all matching entries.
pub async fn find_computers(
    ldap: &mut ldap3::Ldap,
    credentials: &DirectoryCredentials<'_>,
    base_dn: &str,
    query: &ComputerQuery,
    attributes: Vec<&str>,
) -> Result<Vec<NormalizedEntry>, AppError> {
    let filter = build_filter(query);
    debug!(base = base_dn, filter = %filter, "LDAP: поиск компьютера");
    search(
        ldap,
        credentials.ldap_url,
        base_dn,
        Scope::Subtree,
        &filter,
        attributes,
    )
    .await
}

/// Reverse DNS for an IP address.
///
/// Windows: `GetNameInfoW` from `ws2_32` (system resolver: honours DNS
/// suffixes and connection settings). The call uses minimal direct FFI: the
/// function's ABI has been stable since Windows XP and does not depend on
/// generated bindings from the `windows` crate, whose types are awkward to
/// verify in a cross-platform build.
///
/// Other platforms: unsupported - the app targets Windows domain networks.
///
/// # Safety
/// GetNameInfoW is a stable Win32 API; we pass pointers to local repr(C)
/// structures of correct sizes and a buffer of hostlen elements. The
/// function does not retain the pointers after returning.
#[cfg(windows)]
pub fn reverse_dns(ip: &IpAddr) -> Result<String, AppError> {
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const NI_NAMEREQD: i32 = 1;
    const NI_MAXHOST: usize = 1025;

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        /// `s_addr` is stored in network byte order: `Ipv4Addr` octets are
        /// already in that order - assemble the `u32` with the native layout.
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn GetNameInfoW(
            sa: *const u8,
            salen: i32,
            host: *mut u16,
            hostlen: u32,
            serv: *mut u16,
            servlen: u32,
            flags: i32,
        ) -> i32;
    }

    let mut host = [0u16; NI_MAXHOST];
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let addr = SockAddrIn {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: u32::from_ne_bytes(v4.octets()),
                    sin_zero: [0; 8],
                };
                GetNameInfoW(
                    &addr as *const SockAddrIn as *const u8,
                    std::mem::size_of::<SockAddrIn>() as i32,
                    host.as_mut_ptr(),
                    NI_MAXHOST as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let addr = SockAddrIn6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: v6.octets(),
                    sin6_scope_id: 0,
                };
                GetNameInfoW(
                    &addr as *const SockAddrIn6 as *const u8,
                    std::mem::size_of::<SockAddrIn6>() as i32,
                    host.as_mut_ptr(),
                    NI_MAXHOST as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD,
                )
            }
        }
    };

    if rc != 0 {
        return Err(AppError::NotFound(format!(
            "не удалось разрешить IP-адрес {ip} в имя компьютера \
             (обратный DNS не отвечает, код {rc}). Введите имя компьютера вручную."
        )));
    }
    let len = host.iter().position(|&ch| ch == 0).unwrap_or(host.len());
    let name = String::from_utf16_lossy(&host[..len]);
    if name.trim().is_empty() {
        return Err(AppError::NotFound(format!(
            "обратный DNS вернул пустое имя для {ip}; введите имя компьютера вручную"
        )));
    }
    Ok(name)
}

#[cfg(not(windows))]
pub fn reverse_dns(ip: &IpAddr) -> Result<String, AppError> {
    Err(AppError::Validation(format!(
        "поиск по IP-адресу ({ip}) поддерживается только в Windows-сборке: \
         введите имя компьютера вручную"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Trailing `$` from an ADUC copy-paste is allowed.
    fn classifies_netbios_names() {
        assert_eq!(
            parse_query("WS01").unwrap(),
            ComputerQuery::NetBios("ws01".into())
        );
        assert_eq!(
            parse_query("  kma-w0001  ").unwrap(),
            ComputerQuery::NetBios("kma-w0001".into())
        );
        assert_eq!(
            parse_query("WS01$").unwrap(),
            ComputerQuery::NetBios("ws01".into())
        );
    }

    #[test]
    fn classifies_fqdn() {
        assert_eq!(
            parse_query("ws01.company.ru").unwrap(),
            ComputerQuery::Fqdn("ws01.company.ru".into())
        );
        assert_eq!(
            parse_query("WS01.COMPANY.RU.").unwrap(),
            ComputerQuery::Fqdn("ws01.company.ru".into())
        );
    }

    #[test]
    /// A degenerate IPv4 with an out-of-range octet must not sneak
    /// through as an FQDN of numeric labels.
    fn rejects_invalid_input() {
        for bad in [
            "",
            "   ",
            "очень-длинное-имя-компьютера-больше-пятнадцати",
            "ws 01",
            "ws*01",
            "ws01)(cn=*",
            "имя-в-юникоде",
            ".company.ru",
            "ws01..company.ru",
            "10.0.0.256",
        ] {
            assert!(
                matches!(parse_query(bad), Err(AppError::Validation(_))),
                "ожидался отказ для {bad:?}"
            );
        }
    }

    #[test]
    /// Even if validation ever weakens, escaping neutralizes special characters.
    fn filter_is_injection_safe() {
        let query = ComputerQuery::NetBios("ws01".into());
        let filter = build_filter(&query);
        assert_eq!(
            filter,
            "(&(objectCategory=computer)(objectClass=computer)(|(sAMAccountName=ws01$)(cn=ws01)))"
        );

        let hostile = ComputerQuery::Fqdn("a*b)(cn=*.company.ru".into());
        let filter = build_filter(&hostile);
        assert!(filter.contains("\\2a"), "{filter}");
        assert!(!filter.contains(")(cn=*."), "{filter}");
    }

    #[test]
    fn fqdn_filter_also_matches_short_cn() {
        let filter = build_filter(&ComputerQuery::Fqdn("ws01.company.ru".into()));
        assert!(filter.contains("(dNSHostName=ws01.company.ru)"));
        assert!(filter.contains("(cn=ws01)"));
    }
}

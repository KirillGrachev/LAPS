//! Connection setup and authentication (StartTLS/LDAPS, GSSAPI/SSPI).
//!
//! Authentication modes (in descending priority):
//! 1. **Integrated** - SASL GSSAPI under the current Windows session
//!    (Kerberos/NTLM via SSPI). No password is entered or stored: the
//!    engineer works under their own domain account, and read access to
//!    LAPS attributes is delegated to the support group on the AD side.
//! 2. **Simple bind** - the account entered on the login screen
//!    (DN/UPN/sAMAccountName + password from session memory).
//! 3. **Anonymous** - only if no account is set (modern domains forbid
//!    anonymous search; the error is classified in `errors.rs`).

use ldap3::{LdapConnAsync, LdapConnSettings};
use tracing::{debug, info};

use crate::error::AppError;

use super::errors::{auth_error_text, classify_error};
use super::model::{DirectoryCredentials, CONNECT_TIMEOUT, OPERATION_TIMEOUT};

pub(super) fn non_empty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// LDAP URL scheme: `Ldap` - plaintext transport (port 389), requires StartTLS;
/// `Ldaps` - TLS at the socket level (port 636).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scheme {
    Ldap,
    Ldaps,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Scheme::Ldap => "ldap",
            Scheme::Ldaps => "ldaps",
        }
    }
}

/// Parses the URL scheme case-insensitively; returns the scheme and the rest after `://`.
fn split_scheme(url: &str) -> Option<(Scheme, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    match scheme.to_ascii_lowercase().as_str() {
        "ldap" => Some((Scheme::Ldap, rest)),
        "ldaps" => Some((Scheme::Ldaps, rest)),
        _ => None,
    }
}

/// Prepared connection plan: normalized URL and the StartTLS decision.
///
/// The StartTLS decision is made by `TransportPlan`, not the caller: for
/// `ldap://` the extension is enabled automatically (otherwise the password
/// would travel in plaintext), for `ldaps://` it is not needed - the
/// transport is already encrypted. The `use_start_tls` config flag is not
/// read here: validation and config loading force it on for `ldap://`
/// (see `validate_request`, `store::load_from_disk`).
struct TransportPlan {
    url: String,
    start_tls: bool,
}

impl TransportPlan {
    fn new(raw_url: &str) -> Result<Self, AppError> {
        let url = raw_url.trim();
        let (scheme, rest) = split_scheme(url).ok_or_else(|| {
            AppError::Validation("Адрес сервера должен начинаться с ldap:// или ldaps://".into())
        })?;
        let start_tls = scheme == Scheme::Ldap;
        // Defensive invariant: the plan is always encrypted (ldaps:// or ldap:// + StartTLS).
        // The scheme is compared lowercased: the URL may arrive as `LDAP://DC1`.
        if !is_secure_transport(&url.to_ascii_lowercase(), start_tls) {
            return Err(AppError::LdapInsecure(format!(
                "{url}: соединение не шифруется. Используйте ldaps://<dc>:636 \
                 или StartTLS (Настройки → Active Directory)."
            )));
        }
        // The scheme is normalized to lowercase: the session may come from
        // an old config.json with `LDAP://DC1`.
        Ok(Self {
            url: format!("{}://{rest}", scheme.as_str()),
            start_tls,
        })
    }
}

/// Opens an LDAP connection with the given settings.
///
/// The connection driver must stay alive for the whole duration of LDAP work.
pub(super) async fn connect(
    credentials: &DirectoryCredentials<'_>,
) -> Result<ldap3::Ldap, AppError> {
    let plan = TransportPlan::new(credentials.ldap_url)?;

    let mut settings = LdapConnSettings::new().set_conn_timeout(CONNECT_TIMEOUT);
    if plan.start_tls {
        settings = settings.set_starttls(true);
    }
    if credentials.allow_invalid_tls {
        settings = settings.set_no_tls_verify(true);
    }

    let (conn, ldap) = LdapConnAsync::with_settings(settings, &plan.url)
        .await
        .map_err(|e| classify_error(credentials.ldap_url.trim(), &e))?;

    ldap3::drive!(conn);

    if plan.start_tls {
        info!(url = %plan.url, "StartTLS включён (автоматически для ldap://)");
    }
    Ok(ldap)
}

/// Whether the transport is encrypted: `ldaps://` or `ldap://` + StartTLS.
fn is_secure_transport(url: &str, use_start_tls: bool) -> bool {
    url.starts_with("ldaps://") || (url.starts_with("ldap://") && use_start_tls)
}

/// Extracts the host FQDN from an LDAP URL (needed for the `ldap/<fqdn>` SPN in GSSAPI).
///
/// Returns `None` if the URL cannot be parsed into a host: no scheme, empty
/// host, or userinfo (`user:pass@host`) - ldap3 does not support them, and
/// a GSSAPI bind under such an SPN is guaranteed to fail.
#[cfg(any(windows, test))]
pub(super) fn extract_host_fqdn(url: &str) -> Option<String> {
    let (_, authority) = url.split_once("://")?;
    let authority = authority.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority.strip_prefix('[')?.split_once(']')?.0
    } else {
        authority.split(':').next()?
    };
    if host.is_empty() {
        return None;
    }
    Some(host.to_string())
}

/// Authenticates the connection. Returns the bind duration in milliseconds.
///
/// On Windows - the Kerberos/NTLM ticket of the currently logged-in user (SSPI).
pub(super) async fn bind(
    ldap: &mut ldap3::Ldap,
    credentials: &DirectoryCredentials<'_>,
) -> Result<u64, AppError> {
    let started = std::time::Instant::now();

    if credentials.use_integrated_auth {
        #[cfg(windows)]
        {
            let fqdn = extract_host_fqdn(credentials.ldap_url).ok_or_else(|| {
                AppError::Validation(
                    "Не удалось определить имя хоста контроллера домена из адреса сервера".into(),
                )
            })?;
            debug!(fqdn = %fqdn, "LDAP: интегрированная аутентификация (GSSAPI/SSPI)");
            let result = ldap
                .with_timeout(OPERATION_TIMEOUT)
                .sasl_gssapi_bind(&fqdn)
                .await
                .map_err(|e| classify_error(credentials.ldap_url, &e))?;
            if result.rc != 0 {
                return Err(AppError::LdapAuth(format!(
                    "домен отклонил интегрированную аутентификацию текущего пользователя Windows: \
                     код {} ({})",
                    result.rc,
                    result.text.trim()
                )));
            }
            return Ok(started.elapsed().as_millis() as u64);
        }
        #[cfg(not(windows))]
        {
            let _ = ldap;
            return Err(AppError::Validation(
                "Аутентификация под текущей сессией Windows поддерживается только в Windows-сборке. \
                 Отключите её в настройках и укажите учётную запись с паролем."
                    .into(),
            ));
        }
    }

    let (Some(bind_dn), Some(password)) = (
        credentials.bind_dn.and_then(non_empty),
        credentials.password.and_then(non_empty),
    ) else {
        debug!("LDAP: анонимный bind");
        return Ok(0);
    };

    let result = ldap
        .with_timeout(OPERATION_TIMEOUT)
        .simple_bind(bind_dn, password)
        .await
        .map_err(|e| classify_error(credentials.ldap_url, &e))?;
    if result.rc != 0 {
        return Err(AppError::LdapAuth(auth_error_text(result.rc, &result.text)));
    }
    let elapsed = started.elapsed().as_millis() as u64;
    debug!(elapsed_ms = elapsed, "LDAP: bind выполнен");
    Ok(elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_encrypted_transport_for_credentials() {
        assert!(is_secure_transport("ldaps://dc1.company.ru:636", false));
        assert!(is_secure_transport("ldaps://dc1.company.ru", true));
        assert!(is_secure_transport("ldap://dc1.company.ru", true));
        assert!(!is_secure_transport("ldap://dc1.company.ru", false));
        assert!(!is_secure_transport("ldap://dc1.company.ru:389", false));
    }

    #[test]
    fn extracts_host_fqdn_from_ldap_urls() {
        assert_eq!(
            extract_host_fqdn("ldap://dc1.company.ru"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldaps://dc1.company.ru:636"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://10.0.0.5:389/"),
            Some("10.0.0.5".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://dc1.company.ru?x=1"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://dc1.company.ru#frag"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldaps://[fd00::dc1]:636"),
            Some("fd00::dc1".into())
        );
    }

    #[test]
    fn extract_host_fqdn_rejects_unusable_authorities() {
        assert_eq!(extract_host_fqdn("ldap://user:pass@dc1.company.ru"), None);
        assert_eq!(extract_host_fqdn("ldap://"), None);
        assert_eq!(extract_host_fqdn("ldap://:389"), None);
        assert_eq!(extract_host_fqdn("dc1.company.ru"), None);
    }

    #[test]
    fn transport_plan_normalizes_scheme_and_start_tls() {
        let plan = TransportPlan::new("LDAP://DC1.company.ru").expect("валидный план");
        assert_eq!(plan.url, "ldap://DC1.company.ru");
        assert!(plan.start_tls);

        let plan = TransportPlan::new("  ldaps://DC1.company.ru:636  ").expect("валидный план");
        assert_eq!(plan.url, "ldaps://DC1.company.ru:636");
        assert!(!plan.start_tls);
    }

    #[test]
    fn transport_plan_rejects_non_ldap_scheme() {
        assert!(matches!(
            TransportPlan::new("https://dc1.company.ru"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            TransportPlan::new("dc1.company.ru"),
            Err(AppError::Validation(_))
        ));
    }
}

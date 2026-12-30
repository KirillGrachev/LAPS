//! Validation and normalization of configuration input data.
//!
//! Theme and language are normalized by a custom `Deserialize` in
//! `model.rs` (trim + lowercase, unknown -> `System`/`Ru`), so here
//! they are just passed through as is.

use crate::error::AppError;
use url::Url;

use super::model::{AppConfig, SaveConfigRequest};

/// The `url` crate does not distinguish "no userinfo" from "empty userinfo":
/// `ldap://@dc1` parses with an empty username and passes a username-only
/// check. This helper catches any explicit `@` in the authority segment.
fn authority_has_at(raw: &str) -> bool {
    match raw.find("://") {
        Some(i) => {
            let rest = &raw[i + 3..];
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            rest[..end].contains('@')
        }
        None => false,
    }
}

/// Clipboard auto-clear: 0 (disabled) or 10..=300 seconds.
pub(super) fn normalize_clipboard_clear(seconds: u32) -> u32 {
    match seconds {
        0 => 0,
        s => s.clamp(10, 300),
    }
}

/// Validates the LDAP server URL: `ldap://`/`ldaps://` scheme, non-empty
/// host, no whitespace or control characters.
/// An empty URL is allowed until the first save - see `ensure_connection_config`.
pub(super) fn validate_ldap_url(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    // Slash-only input (" / ") collapses to an empty URL, preserving the
    // behavior of the pre-url-crate manual parsing.
    if trimmed.trim_end_matches('/').is_empty() {
        return Ok(String::new());
    }
    // Checked before parsing: the WHATWG parser silently strips \t\n\r,
    // so a post-parse check would never see them.
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::Validation(
            "Адрес сервера содержит недопустимые символы".into(),
        ));
    }
    let url = Url::parse(trimmed).map_err(|_| {
        AppError::Validation(
            "Адрес сервера должен начинаться с ldap:// или ldaps:// (например, ldap://dc1.company.ru)".into(),
        )
    })?;
    let scheme = match url.scheme() {
        "ldap" | "ldaps" => url.scheme(),
        _ => {
            return Err(AppError::Validation(
                "Адрес сервера должен начинаться с ldap:// или ldaps:// (например, ldap://dc1.company.ru)".into(),
            ));
        }
    };
    let host_raw = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| AppError::Validation("В адресе сервера не указано имя хоста".into()))?;
    // IPv6 hosts are returned without brackets; the saved URL keeps them,
    // as before the url-crate migration.
    let host = match url.host() {
        Some(url::Host::Ipv6(addr)) => format!("[{addr}]"),
        _ => host_raw.to_string(),
    };
    // Credentials in the URL are rejected: ldap3 does not support them, and
    // `user:pass@host` is a typical copy-paste from LDAP Explorer that would
    // silently turn into a connection to the wrong host.
    if !url.username().is_empty() || url.password().is_some() || authority_has_at(trimmed) {
        return Err(AppError::Validation(
            "Адрес сервера не должен содержать учётные данные (user:pass@host)".into(),
        ));
    }
    // Query and fragment are not part of a LDAP server address: their
    // presence means the field contains not a server but a URL with
    // parameters.
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AppError::Validation(
            "Адрес сервера не должен содержать параметры запроса или фрагмент".into(),
        ));
    }
    // Rebuilt from components, not `url.as_str()`: the scheme is
    // normalized to lowercase (`LDAP://DC1` -> `ldap://DC1`) and must not
    // break `starts_with("ldap://")` further down; trailing slashes are
    // dropped as before.
    let mut normalized = format!("{scheme}://{host}");
    if let Some(port) = url.port() {
        normalized.push(':');
        normalized.push_str(&port.to_string());
    }
    normalized.push_str(url.path().trim_end_matches('/'));
    Ok(normalized)
}

/// Validates Base DN: a sequence of `KEY=value` RDNs separated by commas.
/// An empty value is allowed (search runs from `defaultNamingContext`).
pub(super) fn validate_base_dn(raw: &str) -> Result<String, AppError> {
    let dn = raw.trim().to_string();
    if dn.is_empty() {
        return Ok(dn);
    }
    if dn.chars().any(|c| c.is_control()) {
        return Err(AppError::Validation(
            "Base DN содержит недопустимые символы".into(),
        ));
    }
    let valid = dn.split(',').all(|part| {
        let part = part.trim();
        match part.split_once('=') {
            Some((key, value)) => !key.trim().is_empty() && !value.trim().is_empty(),
            None => false,
        }
    });
    if !valid {
        return Err(AppError::Validation(
            "Base DN должен иметь вид DC=company,DC=ru или OU=...,DC=company,DC=ru".into(),
        ));
    }
    Ok(dn)
}

/// Full validation of the save request.
pub(super) fn validate_request(request: SaveConfigRequest) -> Result<SaveConfigRequest, AppError> {
    let ldap_url = validate_ldap_url(&request.ldap_url)?;
    // ldap:// without TLS is not allowed: StartTLS is enabled automatically
    // so an old config does not turn into an open channel.
    let use_start_tls = request.use_start_tls || ldap_url.starts_with("ldap://");
    Ok(SaveConfigRequest {
        theme: request.theme,
        language: request.language,
        ldap_url,
        base_dn: validate_base_dn(&request.base_dn)?,
        use_start_tls,
        allow_invalid_tls: request.allow_invalid_tls,
        audit_enabled: request.audit_enabled,
        clipboard_clear_seconds: normalize_clipboard_clear(request.clipboard_clear_seconds),
        test_mode: request.test_mode,
    })
}

/// The normalized connection parameters that an authentication is valid for.
/// Local appearance, audit and clipboard settings do not alter this identity.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ConnectionIdentity {
    ldap_url: String,
    base_dn: String,
    use_start_tls: bool,
    allow_invalid_tls: bool,
    test_mode: bool,
}

impl ConnectionIdentity {
    pub(crate) fn from_config(config: &AppConfig) -> Result<Self, AppError> {
        let ldap_url = validate_ldap_url(&config.ldap_url)?;
        Ok(Self {
            // The transport always upgrades ldap:// to StartTLS; ldaps://
            // negotiates TLS directly, regardless of the old flag.
            use_start_tls: ldap_url.starts_with("ldap://"),
            ldap_url,
            base_dn: config.base_dn.trim().to_owned(),
            allow_invalid_tls: config.allow_invalid_tls,
            test_mode: config.test_mode,
        })
    }

    pub(crate) fn apply(&self, config: &mut AppConfig) {
        config.ldap_url.clone_from(&self.ldap_url);
        config.base_dn.clone_from(&self.base_dn);
        config.use_start_tls = self.use_start_tls;
        config.allow_invalid_tls = self.allow_invalid_tls;
        config.test_mode = self.test_mode;
    }

    pub(crate) fn matches(&self, config: &AppConfig) -> bool {
        Self::from_config(config).is_ok_and(|current| *self == current)
    }

    pub(crate) fn changed(previous: &AppConfig, next: &AppConfig) -> bool {
        Self::from_config(previous).map_or(true, |identity| !identity.matches(next))
    }
}

/// Checks that the configuration allows an LDAP operation.
/// Credentials are checked separately at login (session).
pub fn ensure_connection_config(ldap_url: &str) -> Result<(), AppError> {
    if ldap_url.trim().is_empty() {
        return Err(AppError::Config(
            "Не указан адрес контроллера домена. Откройте «Настройки → Active Directory» \
             и заполните LDAP-адрес (например, ldap://dc1.company.ru)."
                .into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_theme_and_language() {
        // Normalization in the custom `Deserialize` for enums: trim +
        // lowercase, unknown value -> `System`/`Ru`.
        use crate::services::config::{Language, Theme};
        let theme: Theme = serde_json::from_str(r#"" Dark " "#).expect("theme");
        assert_eq!(theme, Theme::Dark);
        let theme: Theme = serde_json::from_str(r#""purple" "#).expect("theme");
        assert_eq!(theme, Theme::System);
        let theme: Theme = serde_json::from_str(r#""light" "#).expect("theme");
        assert_eq!(theme, Theme::Light);

        let language: Language = serde_json::from_str(r#""EN" "#).expect("language");
        assert_eq!(language, Language::En);
        let language: Language = serde_json::from_str(r#"" de " "#).expect("language");
        assert_eq!(language, Language::De);
        let language: Language = serde_json::from_str(r#""en" "#).expect("language");
        assert_eq!(language, Language::En);
        let language: Language = serde_json::from_str(r#"" RU " "#).expect("language");
        assert_eq!(language, Language::Ru);
        // Unknown code falls back to Russian.
        let language: Language = serde_json::from_str(r#""xx" "#).expect("language");
        assert_eq!(language, Language::Ru);
    }

    #[test]
    fn serializes_language_codes_roundtrip() {
        // Every supported code must survive serialize -> deserialize, so the
        // `camelCase` rename yields exactly the lowercase ISO 639-1 code.
        use crate::services::config::Language;
        let codes = [
            "az", "be", "bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr",
            "hu", "hy", "it", "ka", "kk", "ky", "lt", "lv", "mt", "nl", "pl", "pt", "ro", "ru",
            "sk", "sl", "sv", "tg", "tk", "uk", "uz",
        ];
        for code in codes {
            let language: Language =
                serde_json::from_str(&format!("\"{code}\"")).expect("language");
            let serialized = serde_json::to_string(&language).expect("serialize");
            assert_eq!(serialized, format!("\"{code}\""), "roundtrip for {code}");
        }
    }

    #[test]
    fn normalizes_clipboard_clear() {
        assert_eq!(normalize_clipboard_clear(0), 0);
        assert_eq!(normalize_clipboard_clear(5), 10);
        assert_eq!(normalize_clipboard_clear(30), 30);
        assert_eq!(normalize_clipboard_clear(9999), 300);
    }

    #[test]
    fn validates_ldap_urls() {
        assert_eq!(
            validate_ldap_url(" ldap://dc1.company.ru/ ").unwrap(),
            "ldap://dc1.company.ru"
        );
        assert_eq!(
            validate_ldap_url("ldaps://dc1.company.ru:636").unwrap(),
            "ldaps://dc1.company.ru:636"
        );
        // Uppercase scheme is normalized, not rejected: the UI placeholder
        // shows LDAP:// - that is how users paste it in.
        assert_eq!(
            validate_ldap_url("LDAP://DC1.company.ru").unwrap(),
            "ldap://DC1.company.ru"
        );
        assert_eq!(
            validate_ldap_url("LDAPS://dc1.company.ru:636").unwrap(),
            "ldaps://dc1.company.ru:636"
        );
        assert!(validate_ldap_url("").is_ok());
        assert!(matches!(
            validate_ldap_url("dc1.company.ru"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            validate_ldap_url("ldap://"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            validate_ldap_url("ldap://dc1 company.ru"),
            Err(AppError::Validation(_))
        ));
        // Credentials and query/fragment in the server address are rejected.
        for raw in [
            "ldap://user:pass@dc1",
            "ldap://user@dc1",
            "ldap://@dc1",
            "ldaps://@dc1",
            "ldap://dc1?x=y",
            "ldap://dc1#x",
        ] {
            assert!(
                matches!(validate_ldap_url(raw), Err(AppError::Validation(_))),
                "ожидалась ошибка валидации для {raw:?}"
            );
        }
        // A port in host is a normal part of the address, not rejected.
        assert_eq!(
            validate_ldap_url("ldap://dc1:389").unwrap(),
            "ldap://dc1:389"
        );
        // IPv6 literal keeps its brackets after normalization.
        assert_eq!(
            validate_ldap_url("ldap://[::1]:389").unwrap(),
            "ldap://[::1]:389"
        );
    }

    #[test]
    fn validates_base_dn() {
        assert_eq!(
            validate_base_dn(" DC=company,DC=ru ").unwrap(),
            "DC=company,DC=ru"
        );
        assert_eq!(
            validate_base_dn("OU=Workstations,DC=company,DC=ru").unwrap(),
            "OU=Workstations,DC=company,DC=ru"
        );
        assert!(validate_base_dn("").is_ok());
        assert!(matches!(
            validate_base_dn("company.ru"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            validate_base_dn("DC="),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn connection_config_guards() {
        assert!(ensure_connection_config("ldap://dc1").is_ok());
        assert!(matches!(
            ensure_connection_config(""),
            Err(AppError::Config(_))
        ));
        assert!(matches!(
            ensure_connection_config("   "),
            Err(AppError::Config(_))
        ));
    }
}

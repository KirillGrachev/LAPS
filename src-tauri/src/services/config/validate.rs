//! Validation and normalization of configuration input data.
//!
//! Theme and language are normalized by a custom `Deserialize` in
//! `model.rs` (trim + lowercase, unknown -> `System`/`Ru`), so here
//! they are just passed through as is.

use crate::error::AppError;

use super::model::SaveConfigRequest;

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
    let url = raw.trim().trim_end_matches('/').to_string();
    if url.is_empty() {
        return Ok(url);
    }
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("ldap://") || lower.starts_with("ldaps://")) {
        return Err(AppError::Validation(
            "Адрес сервера должен начинаться с ldap:// или ldaps:// (например, ldap://dc1.company.ru)".into(),
        ));
    }
    let rest = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    let host_port = rest.split('/').next().unwrap_or_default();
    if host_port.is_empty() {
        return Err(AppError::Validation(
            "В адресе сервера не указано имя хоста".into(),
        ));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::Validation(
            "Адрес сервера содержит недопустимые символы".into(),
        ));
    }
    // Credentials in the URL are rejected: ldap3 does not support them, and
    // `user:pass@host` is a typical copy-paste from LDAP Explorer that would
    // silently turn into a connection to the wrong host.
    if host_port.contains('@') {
        return Err(AppError::Validation(
            "Адрес сервера не должен содержать учётные данные (user:pass@host)".into(),
        ));
    }
    // Query and fragment are not part of a LDAP server address: their
    // presence means the field contains not a server but a URL with
    // parameters.
    if rest.contains('?') || rest.contains('#') {
        return Err(AppError::Validation(
            "Адрес сервера не должен содержать параметры запроса или фрагмент".into(),
        ));
    }
    // The scheme is normalized to lowercase: `LDAP://DC1` is a valid URL
    // and must not break `starts_with("ldap://")` further down.
    let scheme = if lower.starts_with("ldaps://") {
        "ldaps"
    } else {
        "ldap"
    };
    Ok(format!("{scheme}://{rest}"))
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
        let language: Language = serde_json::from_str(r#""de" "#).expect("language");
        assert_eq!(language, Language::Ru);
        let language: Language = serde_json::from_str(r#""en" "#).expect("language");
        assert_eq!(language, Language::En);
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

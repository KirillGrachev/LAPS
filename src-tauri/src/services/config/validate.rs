//! Валидация и нормализация входных данных конфигурации.
//!
//! Тема и язык нормализуются кастомным `Deserialize` в `model.rs`
//! (trim + lowercase, неизвестное → `System`/`Ru`), поэтому здесь
//! они просто пропускаются как есть.

use crate::error::AppError;

use super::model::SaveConfigRequest;

/// Автоочистка буфера: 0 (выключена) или 10..=300 секунд.
pub(super) fn normalize_clipboard_clear(seconds: u32) -> u32 {
    match seconds {
        0 => 0,
        s => s.clamp(10, 300),
    }
}

/// Проверяет URL LDAP-сервера: схема `ldap://`/`ldaps://`, непустой хост,
/// отсутствие пробелов и управляющих символов.
/// Пустой URL допустим до первого сохранения - но см. `ensure_connection_config`.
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
    // Учётные данные в URL отклоняются: ldap3 их не поддерживает, а
    // `user:pass@host` - типичный копипаст из LDAP Explorer, который молча
    // превратился бы в обращение к чужому хосту.
    if host_port.contains('@') {
        return Err(AppError::Validation(
            "Адрес сервера не должен содержать учётные данные (user:pass@host)".into(),
        ));
    }
    // Query и фрагмент не входят в адрес LDAP-сервера: наличие этих
    // символов означает, что в поле введён не сервер, а URL с параметрами.
    if rest.contains('?') || rest.contains('#') {
        return Err(AppError::Validation(
            "Адрес сервера не должен содержать параметры запроса или фрагмент".into(),
        ));
    }
    // Схема нормализуется к нижнему регистру: `LDAP://DC1` - валидный URL,
    // и он не должен ломать `starts_with("ldap://")` ниже по коду.
    let scheme = if lower.starts_with("ldaps://") {
        "ldaps"
    } else {
        "ldap"
    };
    Ok(format!("{scheme}://{rest}"))
}

/// Проверяет Base DN: последовательность RDN `KEY=value`, разделённых запятыми.
/// Пустое значение допустимо (поиск от `defaultNamingContext`).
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

/// Полная валидация запроса сохранения.
pub(super) fn validate_request(request: SaveConfigRequest) -> Result<SaveConfigRequest, AppError> {
    let ldap_url = validate_ldap_url(&request.ldap_url)?;
    // ldap:// без TLS не пропускаем: включаем StartTLS автоматически,
    // чтобы старый конфиг не превратился в открытый канал.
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

/// Проверка, что конфигурация позволяет выполнить LDAP-операцию.
/// Учётные данные проверяются отдельно при входе (сессия).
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
        // Нормализация в кастомном `Deserialize` для enum: trim + lowercase,
        // неизвестное значение → `System`/`Ru`.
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
        // Схема в верхнем регистре нормализуется, а не отклоняется:
        // placeholder в интерфейсе показывает LDAP:// - так вводят копипастом.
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
        // Учётные данные и query/fragment в адресе сервера отклоняются.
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
        // Порт в host - обычная часть адреса, не отклоняется.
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

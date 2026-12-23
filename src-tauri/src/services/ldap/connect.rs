//! Установка соединения и аутентификация (StartTLS/LDAPS, GSSAPI/SSPI).
//!
//! Режимы аутентификации (по убыванию приоритета):
//! 1. **Интегрированная** - SASL GSSAPI под текущей сессией Windows
//!    (Kerberos/NTLM через SSPI). Пароль не вводится и не хранится:
//!    инженер работает под своей доменной учёткой, права чтения
//!    LAPS-атрибутов делегируются группе поддержки на стороне AD.
//! 2. **Простой bind** - учётная запись, введённая на экране входа
//!    (DN/UPN/sAMAccountName + пароль из памяти сессии).
//! 3. **Анонимный** - только если учётка не задана (современные домены
//!    анонимный поиск запрещают; ошибка классифицируется в `errors.rs`).

use ldap3::{LdapConnAsync, LdapConnSettings};
use tracing::{debug, info};

use crate::error::AppError;

use super::errors::{auth_error_text, classify_error};
use super::model::{DirectoryCredentials, CONNECT_TIMEOUT, OPERATION_TIMEOUT};

pub(super) fn non_empty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Схема LDAP-URL: `Ldap` - открытый транспорт (порт 389), требует StartTLS;
/// `Ldaps` - TLS на уровне сокета (порт 636).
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

/// Разбирает схему URL без учёта регистра; возвращает схему и остаток после `://`.
fn split_scheme(url: &str) -> Option<(Scheme, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    match scheme.to_ascii_lowercase().as_str() {
        "ldap" => Some((Scheme::Ldap, rest)),
        "ldaps" => Some((Scheme::Ldaps, rest)),
        _ => None,
    }
}

/// Подготовленный план подключения: нормализованный URL и решение о StartTLS.
///
/// Решение о StartTLS принимает `TransportPlan`, а не вызывающий код:
/// для `ldap://` расширение включается автоматически (иначе пароль шёл бы
/// по открытому каналу), для `ldaps://` оно не нужно - транспорт уже шифрован.
/// Флаг `use_start_tls` из конфигурации здесь не читается: валидация и
/// загрузка конфига принудительно включают его для `ldap://`
/// (см. `validate_request`, `store::load_from_disk`).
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
        // Защитная инвариация: план всегда зашифрован (ldaps:// или ldap:// + StartTLS).
        // Схема сравнивается в нижнем регистре: URL может прийти как `LDAP://DC1`.
        if !is_secure_transport(&url.to_ascii_lowercase(), start_tls) {
            return Err(AppError::LdapInsecure(format!(
                "{url}: соединение не шифруется. Используйте ldaps://<dc>:636 \
                 или StartTLS (Настройки → Active Directory)."
            )));
        }
        // Схема нормализуётся к нижнему регистру: сессия может прийти
        // из старого config.json с `LDAP://DC1`.
        Ok(Self {
            url: format!("{}://{rest}", scheme.as_str()),
            start_tls,
        })
    }
}

/// Открывает LDAP-соединение с заданными настройками.
///
/// Драйвер соединения должен жить всё время работы с LDAP.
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

/// Шифруется ли транспорт: `ldaps://` или `ldap://` + StartTLS.
fn is_secure_transport(url: &str, use_start_tls: bool) -> bool {
    url.starts_with("ldaps://") || (url.starts_with("ldap://") && use_start_tls)
}

/// Извлекает FQDN хоста из LDAP-URL (нужен для SPN `ldap/<fqdn>` в GSSAPI).
///
/// Возвращает `None`, если URL нельзя разобрать в хост: нет схемы, пустой
/// хост или userinfo (`user:pass@host`) - ldap3 их не поддерживает, и
/// GSSAPI-привязка под таким SPN гарантированно провалится.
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

/// Аутентификация соединения. Возвращает длительность bind, мс.
///
/// На Windows - Kerberos/NTLM-билет текущего вошедшего в систему пользователя (SSPI).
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

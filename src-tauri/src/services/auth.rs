//! Сервис входа: бизнес-логика аутентификации отделена от команды.
//!
//! Вход выполняется при каждом запуске приложения: явная учётная запись
//! (простой bind) или под текущей сессией Windows (SASL GSSAPI/SSPI,
//! только Windows-сборки). Учётные данные живят только в памяти процесса:
//! сервис проверяет аргументы, строит DirectoryCredentials, открывает
//! сессию, разbind'ит соединение и формирует actor для сессии и аудита.

use ldap3::Ldap;
use zeroize::Zeroizing;

use crate::error::AppError;
#[cfg(windows)]
use crate::services::audit::current_actor;
use crate::services::config::AppConfig;
use crate::services::ldap::{open_session, DirectoryCredentials};

/// Итог аутентификации: actor и учётные данные явного входа для сессии.
pub struct AuthOutcome {
    pub actor: String,
    pub integrated: bool,
    pub account: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

/// Аутентификация при входе в приложение.
///
/// * `sso = true`: SASL GSSAPI bind под текущей сессией Windows
///   (только Windows-сборки); аргументы учётки игнорируются;
/// * иначе: обязательные `account` (DN / UPN / `DOMAIN\user`) и `password`,
///   простой bind; секрет остаётся только в памяти процесса.
///
/// `machine_name` - имя машины из `std::env::var("COMPUTERNAME")`
/// команды: actor явного входа строится как `{account}@{machine}`.
pub async fn authenticate(
    config: &AppConfig,
    account: Option<String>,
    password: Option<Zeroizing<String>>,
    sso: bool,
    machine_name: Option<String>,
) -> Result<AuthOutcome, AppError> {
    if sso {
        #[cfg(windows)]
        {
            let creds = build_credentials(config, None, None, true)?;
            let (mut ldap, _bind_ms) = open_session(&creds).await?;
            log_unbind_error(&mut ldap).await;
            Ok(AuthOutcome {
                actor: current_actor(true, None),
                integrated: true,
                account: None,
                password: None,
            })
        }
        #[cfg(not(windows))]
        {
            Err(AppError::Validation(
                "Вход под сессией Windows доступен только в Windows-сборке".into(),
            ))
        }
    } else {
        let account = validate_account(account)?;
        let password = validate_password(password)?;

        let creds = build_credentials(
            config,
            Some(account.as_str()),
            Some(password.as_str()),
            false,
        )?;
        let (mut ldap, _bind_ms) = open_session(&creds).await?;
        log_unbind_error(&mut ldap).await;

        Ok(AuthOutcome {
            actor: explicit_actor(&account, machine_name.as_deref()),
            integrated: false,
            account: Some(account),
            password: Some(password),
        })
    }
}

/// Единая точка сборки учётных данных: режимы входа различаются только
/// парой `bind_dn`/`password` и флагом интегрированной аутентификации.
/// Адрес валидируется конструктором [`DirectoryCredentials::new`].
fn build_credentials<'a>(
    config: &'a AppConfig,
    bind_dn: Option<&'a str>,
    password: Option<&'a str>,
    use_integrated_auth: bool,
) -> Result<DirectoryCredentials<'a>, AppError> {
    DirectoryCredentials::new(
        &config.ldap_url,
        &config.base_dn,
        bind_dn,
        password,
        config.use_start_tls,
        config.allow_invalid_tls,
        use_integrated_auth,
    )
}

/// Учётная запись явного входа: обязательна, пробелы по краям отбрасываются.
fn validate_account(account: Option<String>) -> Result<String, AppError> {
    account
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Validation("Укажите учётную запись".into()))
}

/// Пароль явного входа: обязателен, пустая строка - отказ.
fn validate_password(password: Option<Zeroizing<String>>) -> Result<Zeroizing<String>, AppError> {
    password
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Validation("Укажите пароль".into()))
}

/// Actor явного входа: `{account}@{machine}` либо просто учётная запись.
fn explicit_actor(account: &str, machine_name: Option<&str>) -> String {
    match machine_name {
        Some(machine) => format!("{account}@{machine}"),
        None => account.to_string(),
    }
}

/// Разорвать соединение после bind. Ошибка unbind не ломает вход, но не
/// игнорируется молча: логируется для диагностики (без секретов).
async fn log_unbind_error(ldap: &mut Ldap) {
    if let Err(error) = ldap.unbind().await {
        tracing::warn!(%error, "не удалось разорвать LDAP-соединение после входа");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Валидация явного входа: пустая/пробельная учётка и пустой пароль - отказ.
    fn validation_rejects_empty_account_and_password() {
        for account in [None, Some(String::new()), Some("   ".to_string())] {
            let Err(AppError::Validation(message)) = validate_account(account) else {
                panic!("ожидался отказ валидации");
            };
            assert_eq!(message, "Укажите учётную запись");
        }

        let Err(AppError::Validation(message)) = validate_password(None) else {
            panic!("ожидался отказ валидации");
        };
        assert_eq!(message, "Укажите пароль");

        let Err(AppError::Validation(message)) =
            validate_password(Some(Zeroizing::new(String::new())))
        else {
            panic!("ожидался отказ валидации");
        };
        assert_eq!(message, "Укажите пароль");
    }

    #[test]
    /// Учётная запись обрезается по краям, непустая проходит валидацию.
    fn account_is_trimmed_on_validation() {
        let account = validate_account(Some("  user@corp  ".to_string())).unwrap();
        assert_eq!(account, "user@corp");
    }

    #[test]
    /// Actor явного входа: `{account}@{machine}` либо просто учётная запись.
    fn explicit_actor_appends_machine_name() {
        assert_eq!(explicit_actor("user", Some("WS01")), "user@WS01");
        assert_eq!(explicit_actor("user", None), "user");
    }
}

//! Сервис входа: бизнес-логика аутентификации отделена от команды.
//!
//! Вход выполняется при каждом запуске приложения: явная учётная запись
//! (простой bind) или под текущей сессией Windows (SASL GSSAPI/SSPI,
//! только Windows-сборки). Учётные данные живят только в памяти процесса:
//! сервис проверяет аргументы, строит DirectoryCredentials, открывает
//! сессию, разbind'ит соединение и формирует actor для сессии и аудита.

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
    let base = DirectoryCredentials {
        ldap_url: &config.ldap_url,
        base_dn: &config.base_dn,
        bind_dn: None,
        password: None,
        use_start_tls: config.use_start_tls,
        allow_invalid_tls: config.allow_invalid_tls,
        use_integrated_auth: false,
    };

    if sso {
        #[cfg(windows)]
        {
            let creds = DirectoryCredentials {
                use_integrated_auth: true,
                ..base
            };
            let (mut ldap, _bind_ms) = open_session(&creds).await?;
            let _ = ldap.unbind().await;
            Ok(AuthOutcome {
                actor: current_actor(true, None),
                integrated: true,
                account: None,
                password: None,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = base;
            Err(AppError::Validation(
                "Вход под сессией Windows доступен только в Windows-сборке".into(),
            ))
        }
    } else {
        let account = account
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| AppError::Validation("Укажите учётную запись".into()))?;
        let password = password
            .filter(|value| !value.is_empty())
            .ok_or_else(|| AppError::Validation("Укажите пароль".into()))?;

        let creds = DirectoryCredentials {
            bind_dn: Some(&account),
            password: Some(password.as_str()),
            ..base
        };
        let (mut ldap, _bind_ms) = open_session(&creds).await?;
        let _ = ldap.unbind().await;

        let actor = match machine_name {
            Some(machine) => format!("{account}@{machine}"),
            None => account.clone(),
        };
        Ok(AuthOutcome {
            actor,
            integrated: false,
            account: Some(account),
            password: Some(password),
        })
    }
}

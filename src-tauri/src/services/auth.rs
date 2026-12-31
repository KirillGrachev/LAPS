//! Login service: authentication business logic is separate from the command.
//!
//! Login happens on every app start: explicit account (simple bind) or the
//! current Windows session (SASL GSSAPI/SSPI, Windows builds only).
//! Credentials live only in process memory: the service validates arguments,
//! builds DirectoryCredentials, opens a session, unbinds the connection and
//! forms the actor for the session and audit.

use ldap3::Ldap;
use zeroize::Zeroizing;

use crate::error::AppError;
#[cfg(windows)]
use crate::services::audit::current_actor;
use crate::services::config::AppConfig;
use crate::services::ldap::{open_session, DirectoryCredentials};

/// Authentication result: actor and explicit-login credentials for the session.
pub struct AuthOutcome {
    pub actor: String,
    pub integrated: bool,
    pub account: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

/// Authentication on app login.
///
/// * `sso = true`: SASL GSSAPI bind under the current Windows session
///   (Windows builds only); account arguments are ignored;
/// * otherwise: required `account` (DN / UPN / `DOMAIN\user`) and `password`,
///   simple bind; the secret stays only in process memory.
///
/// `machine_name` - the machine name from the command's
/// `std::env::var("COMPUTERNAME")`: the explicit-login actor is `{account}@{machine}`.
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

/// Single point of credential assembly: login modes differ only by the
/// `bind_dn`/`password` pair and the integrated-auth flag.
/// The address is validated by [`DirectoryCredentials::new`].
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

/// Explicit-login account: required, whitespace at the edges is trimmed.
fn validate_account(account: Option<String>) -> Result<String, AppError> {
    account
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Validation("Укажите учётную запись".into()))
}

/// Explicit-login password: required, empty string is rejected.
fn validate_password(password: Option<Zeroizing<String>>) -> Result<Zeroizing<String>, AppError> {
    password
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Validation("Укажите пароль".into()))
}

/// Explicit-login actor: `{account}@{machine}` or just the account.
fn explicit_actor(account: &str, machine_name: Option<&str>) -> String {
    match machine_name {
        Some(machine) => format!("{account}@{machine}"),
        None => account.to_string(),
    }
}

/// Unbind after login. An unbind error does not break login but is not
/// silently ignored: it is logged for diagnostics (without secrets).
async fn log_unbind_error(ldap: &mut Ldap) {
    if let Err(error) = ldap.unbind().await {
        tracing::warn!(
            code = crate::services::ldap::classify_transport_error("", &error).code(),
            "не удалось разорвать LDAP-соединение после входа"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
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
    fn account_is_trimmed_on_validation() {
        let account = validate_account(Some("  user@corp  ".to_string())).unwrap();
        assert_eq!(account, "user@corp");
    }

    #[test]
    fn explicit_actor_appends_machine_name() {
        assert_eq!(explicit_actor("user", Some("WS01")), "user@WS01");
        assert_eq!(explicit_actor("user", None), "user");
    }
}

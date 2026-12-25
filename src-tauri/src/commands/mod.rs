//! IPC command registry and shared helper mechanisms.

pub mod audit;
pub mod auth;
pub mod config;
pub mod laps;
pub mod system;

use std::path::Path;

use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::config::{ensure_connection_config, AppConfig, ConfigStore};
use crate::services::ldap::DirectoryCredentials;
use crate::state::{AppState, Session};

/// Run blocking work outside the main thread.
///
/// In Tauri v2 **synchronous** commands run on the window's main thread
/// (the window/WebView event loop). Reading configuration and writing the
/// audit log on such a thread would freeze the UI. Therefore all blocking
/// operations are wrapped in `spawn_blocking`: the main thread only awaits the
/// finished result in an async task, keeping the window responsive.
pub(crate) async fn run_blocking<F, T>(job: F) -> Result<T, AppError>
where
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(job)
        .await
        .map_err(|e| AppError::Internal(format!("блокирующая задача завершилась аварией: {e}")))?
}

/// A session ready for AD work: configuration + login credentials.
///
/// The credential source is the live login session ([`Session`], kept only in
/// process memory): for SSO this is the integrated authentication flag, for
/// explicit login the account and password entered at launch (the password is
/// wrapped in `Zeroizing` and lives until the app exits). Before login,
/// commands that touch AD are rejected with [`AppError::NotAuthenticated`].
pub(crate) struct AdSession {
    pub config: AppConfig,
    /// Subject for the audit log.
    pub actor: String,
    pub integrated: bool,
    pub account: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

impl AdSession {
    /// Session for commands that require login (search, rotation, audit-copy).
    pub async fn gated(state: &AppState) -> Result<Self, AppError> {
        Self::build(state, true).await
    }

    /// Session for commands available before login (connection test):
    /// credentials are taken from the live session if present, otherwise SSO
    /// or anonymous mode - the result is honest and marked with `auth_mode`.
    pub async fn ungated(state: &AppState) -> Result<Self, AppError> {
        Self::build(state, false).await
    }

    /// Assemble the session: configuration and live-login credentials.
    ///
    /// Before login only anonymous mode is available (or SSO inside a live
    /// session). The configuration no longer stores the authentication mode -
    /// it is chosen by the user on the login screen.
    async fn build(state: &AppState, gated: bool) -> Result<Self, AppError> {
        let config_dir = state.config_dir.clone();
        let config = run_blocking(move || ConfigStore::load(&config_dir)).await?;
        ensure_connection_config(&config.ldap_url)?;

        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(session) => Ok(Self {
                actor: session.actor.clone(),
                integrated: session.integrated,
                account: session.account.clone(),
                password: session.password.clone(),
                config,
            }),
            None if gated => Err(AppError::NotAuthenticated),
            None => Ok(Self {
                actor: crate::services::audit::current_actor(true, None),
                integrated: false,
                account: None,
                password: None,
                config,
            }),
        }
    }

    /// Credentials for the LDAP connection (borrows session fields).
    ///
    /// The source of truth is the login session, not a configuration draft:
    /// changing the mode in settings must not break the current session.
    /// The address is validated by the [`DirectoryCredentials::new`]
    /// constructor.
    pub fn credentials(&self) -> Result<DirectoryCredentials<'_>, AppError> {
        DirectoryCredentials::new(
            &self.config.ldap_url,
            &self.config.base_dn,
            self.account.as_deref(),
            self.password.as_deref().map(|s| s.as_str()),
            self.config.use_start_tls,
            self.config.allow_invalid_tls,
            self.integrated,
        )
    }

    /// Authentication mode for diagnostics (`ConnectionTest`).
    pub fn auth_mode(&self) -> AuthMode {
        if self.integrated {
            AuthMode::Integrated
        } else if self.account.is_some() {
            AuthMode::Account
        } else {
            AuthMode::Anonymous
        }
    }

    /// Whether local audit is enabled.
    pub fn audit_enabled(&self) -> bool {
        self.config.audit_enabled
    }
}

/// Session authentication mode for diagnostics (`ConnectionTest.authMode`).
///
/// The string representation is a contract with the frontend: the values
/// `"integrated"` / `"account"` / `"anonymous"` are stable and do not change.
pub(crate) enum AuthMode {
    /// Login under the current Windows session (SSO).
    Integrated,
    /// Explicit login by account and password.
    Account,
    /// Before login: anonymous mode.
    Anonymous,
}

impl AuthMode {
    /// Mode string label for the frontend and logs.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Integrated => "integrated",
            Self::Account => "account",
            Self::Anonymous => "anonymous",
        }
    }
}

/// Log an event (if audit is enabled). Write errors are swallowed: the log is
/// an auxiliary mechanism and must not break the main operation.
pub(crate) async fn write_audit(
    state: &AppState,
    enabled: bool,
    event: crate::services::audit::AuditEvent,
) {
    if !enabled {
        return;
    }
    let logger = state.audit.clone();
    let _ = run_blocking(move || {
        logger.append(event);
        Ok(())
    })
    .await;
}

/// Read the session guard without panicking on a poisoned mutex.
pub(crate) fn session_guard(state: &AppState) -> std::sync::MutexGuard<'_, Option<Session>> {
    state.session.lock().unwrap_or_else(|e| e.into_inner())
}

/// Path to the data folder (for commands that do not need a session).
pub(crate) fn config_dir(state: &AppState) -> &Path {
    &state.config_dir
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Mode string labels are the frontend contract (`authMode`).
    fn auth_mode_labels_match_frontend_contract() {
        assert_eq!(AuthMode::Integrated.as_str(), "integrated");
        assert_eq!(AuthMode::Account.as_str(), "account");
        assert_eq!(AuthMode::Anonymous.as_str(), "anonymous");
    }
}

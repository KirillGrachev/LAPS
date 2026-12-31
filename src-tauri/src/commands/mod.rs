//! IPC command registry and shared helper mechanisms.

pub mod audit;
pub mod auth;
pub mod config;
pub mod laps;
pub mod system;

use std::path::Path;

use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::config::{
    ensure_connection_config, AppConfig, ConfigStore, ConnectionIdentity,
};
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

/// Load the effective connection policy while the caller holds connection_gate.
/// A read failure invalidates pending/active authentication, but anonymous
/// configuration diagnostics retain their original error.
pub(crate) async fn load_connection_config(state: &AppState) -> Result<AppConfig, AppError> {
    load_connection_config_with(state, || {
        let dir = state.config_dir.clone();
        run_blocking(move || ConfigStore::load(&dir))
    })
    .await
}

async fn load_connection_config_with<F, Fut>(
    state: &AppState,
    load: F,
) -> Result<AppConfig, AppError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<AppConfig, AppError>>,
{
    match load().await {
        Ok(config) => {
            if state.revoke_mismatched_session(&config) {
                system::clear_clipboard_if_secret(state);
                Err(AppError::NotAuthenticated)
            } else {
                Ok(config)
            }
        }
        Err(error) => {
            let had_session = state.invalidate_session().is_some();
            system::clear_clipboard_if_secret(state);
            if had_session {
                Err(AppError::NotAuthenticated)
            } else {
                Err(error)
            }
        }
    }
}

/// Check the authenticated generation and disk policy immediately before
/// returning a response. A stale response never reads or revokes a new session.
pub(crate) async fn revalidate_generation(
    state: &AppState,
    generation: u64,
) -> Result<(), AppError> {
    revalidate_generation_with(state, generation, || {
        let dir = state.config_dir.clone();
        run_blocking(move || ConfigStore::load(&dir))
    })
    .await
}

async fn revalidate_generation_with<F, Fut>(
    state: &AppState,
    generation: u64,
    load: F,
) -> Result<(), AppError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<AppConfig, AppError>>,
{
    let _gate = state.connection_gate.lock().await;
    {
        let guard = session_guard(state);
        if state.generation() != generation
            || guard
                .as_ref()
                .is_none_or(|session| session.generation != generation)
        {
            return Err(AppError::NotAuthenticated);
        }
    }

    // No session mutex is held while the blocking configuration read runs.
    load_connection_config_with(state, load)
        .await
        .map(|_| ())
        .map_err(|_| AppError::NotAuthenticated)
}

/// A session ready for AD work: configuration + login credentials.
///
/// The credential source is the live login session ([`Session`], kept only in
/// process memory): for SSO this is the integrated authentication flag, for
/// explicit login the account and password entered at launch (the password is
/// wrapped in `Zeroizing` and lives until the app exits). Before login,
/// commands that touch AD are rejected with [`AppError::NotAuthenticated`].
pub(crate) struct AdSession {
    generation: Option<u64>,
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
        let _gate = state.connection_gate.lock().await;
        let mut config = load_connection_config(state).await?;
        if config.test_mode {
            return Err(AppError::NotAuthenticated);
        }
        let identity = ConnectionIdentity::from_config(&config)?;
        identity.apply(&mut config);
        ensure_connection_config(&config.ldap_url)?;

        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(session) => {
                // Assemble credentials only with the endpoint used to sign in.
                session.connection.apply(&mut config);
                Ok(Self {
                    generation: Some(session.generation),
                    actor: session.actor.clone(),
                    integrated: session.integrated,
                    account: session.account.clone(),
                    password: session.password.clone(),
                    config,
                })
            }
            None if gated => Err(AppError::NotAuthenticated),
            None => Ok(Self {
                generation: None,
                actor: crate::services::audit::current_actor(true, None),
                integrated: false,
                account: None,
                password: None,
                config,
            }),
        }
    }

    /// Do not return old authenticated results after logout, reauthentication,
    /// or a connection policy change. An already authorized remote operation
    /// may have completed; its audit event must still be written.
    pub(crate) async fn ensure_current(&self, state: &AppState) -> Result<(), AppError> {
        self.ensure_current_with(state, || {
            let dir = state.config_dir.clone();
            run_blocking(move || ConfigStore::load(&dir))
        })
        .await
    }

    async fn ensure_current_with<F, Fut>(&self, state: &AppState, load: F) -> Result<(), AppError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<AppConfig, AppError>>,
    {
        let Some(generation) = self.generation else {
            return Ok(());
        };
        revalidate_generation_with(state, generation, load).await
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

    fn response_fixture() -> (AppState, AdSession) {
        use std::sync::{atomic::AtomicU64, Arc, Mutex, RwLock};

        let config = AppConfig {
            ldap_url: "ldaps://dc.demo.test:636".into(),
            base_dn: "DC=demo,DC=test".into(),
            ..Default::default()
        };
        let dir = std::path::PathBuf::from("synthetic-unused-response-test");
        let state = AppState {
            audit: crate::services::audit::AuditLogger::new(dir.clone()),
            config_dir: dir,
            session: Arc::new(Mutex::new(Some(Session {
                connection: ConnectionIdentity::from_config(&config).expect("fixture identity"),
                generation: 0,
                actor: "synthetic actor".into(),
                integrated: true,
                account: None,
                password: None,
            }))),
            connection_gate: Arc::new(tokio::sync::Mutex::new(())),
            generation: Arc::new(AtomicU64::new(0)),
            clipboard_secret: Arc::new(Mutex::new(
                crate::services::clipboard::ClipboardTracker::default(),
            )),
            clipboard_shutdown: Arc::new(crate::services::clipboard::ClipboardShutdown::default()),
            last_normal_bounds: Arc::new(RwLock::new(None)),
        };
        let operation = AdSession {
            generation: Some(0),
            config,
            actor: "synthetic actor".into(),
            integrated: true,
            account: None,
            password: None,
        };
        (state, operation)
    }

    #[tokio::test]
    async fn response_revalidation_revokes_on_changed_policy() {
        let (state, operation) = response_fixture();
        let mut current = operation.config.clone();
        current.allow_invalid_tls = true;
        let result = operation
            .ensure_current_with(&state, || async { Ok(current) })
            .await;
        assert!(matches!(result, Err(AppError::NotAuthenticated)));
        assert!(session_guard(&state).is_none());
        assert_eq!(state.generation(), 1);
    }

    #[tokio::test]
    async fn response_revalidation_fails_closed_on_loader_error() {
        let (state, operation) = response_fixture();
        let result = operation
            .ensure_current_with(&state, || async {
                Err(AppError::Internal("synthetic read failure".into()))
            })
            .await;
        assert!(matches!(result, Err(AppError::NotAuthenticated)));
        assert!(session_guard(&state).is_none());
    }

    #[tokio::test]
    async fn response_revalidation_preserves_preferences() {
        let (state, operation) = response_fixture();
        let mut current = operation.config.clone();
        current.clipboard_clear_seconds = 42;
        assert!(operation
            .ensure_current_with(&state, || async { Ok(current) })
            .await
            .is_ok());
        assert!(session_guard(&state).is_some());
        assert_eq!(state.generation(), 0);
    }

    #[tokio::test]
    async fn response_revalidation_skips_io_for_stale_and_anonymous_results() {
        let (state, mut operation) = response_fixture();
        drop(state.invalidate_session());
        let lookup_count = std::cell::Cell::new(0);
        let stale = operation
            .ensure_current_with(&state, || async {
                lookup_count.set(lookup_count.get() + 1);
                Ok(AppConfig::default())
            })
            .await;
        assert!(matches!(stale, Err(AppError::NotAuthenticated)));
        operation.generation = None;
        let anonymous = operation
            .ensure_current_with(&state, || async {
                lookup_count.set(lookup_count.get() + 1);
                Ok(AppConfig::default())
            })
            .await;
        assert!(anonymous.is_ok());
        assert_eq!(lookup_count.get(), 0);
    }

    #[tokio::test]
    async fn admission_failure_revokes_active_session_but_preserves_anonymous_error() {
        let (state, _) = response_fixture();
        let _gate = state.connection_gate.lock().await;
        {
            let mut guard = session_guard(&state);
            let session = guard.as_mut().expect("synthetic session");
            session.integrated = false;
            session.account = Some("synthetic actor".into());
            session.password = Some(Zeroizing::new("SYNTHETIC-DEMO-NOT-A-CREDENTIAL".into()));
        }
        let active = load_connection_config_with(&state, || async {
            Err(AppError::Internal("synthetic loader failure".into()))
        })
        .await;
        assert!(matches!(active, Err(AppError::NotAuthenticated)));
        assert!(session_guard(&state).is_none());
        assert_eq!(state.generation(), 1);

        let anonymous = load_connection_config_with(&state, || async {
            Err(AppError::Internal(
                "synthetic anonymous setup failure".into(),
            ))
        })
        .await;
        assert!(
            matches!(anonymous, Err(AppError::Internal(text)) if text == "synthetic anonymous setup failure")
        );
        assert!(session_guard(&state).is_none());
        assert_eq!(state.generation(), 2);
    }

    #[tokio::test]
    async fn admission_revokes_when_configuration_falls_back_to_defaults() {
        let (state, _) = response_fixture();
        let _gate = state.connection_gate.lock().await;
        let result =
            load_connection_config_with(&state, || async { Ok(AppConfig::default()) }).await;
        assert!(matches!(result, Err(AppError::NotAuthenticated)));
        assert!(session_guard(&state).is_none());
        assert_eq!(state.generation(), 1);
    }

    #[tokio::test]
    async fn login_response_revalidation_does_not_touch_newer_session() {
        let (state, operation) = response_fixture();
        let old_generation = state.generation();
        {
            let _gate = state.connection_gate.lock().await;
            let old = state.invalidate_session().expect("synthetic old session");
            *session_guard(&state) = Some(Session {
                generation: state.generation(),
                actor: "new synthetic actor".into(),
                ..old
            });
        }
        let lookup_count = std::cell::Cell::new(0);
        let stale = revalidate_generation_with(&state, old_generation, || async {
            lookup_count.set(lookup_count.get() + 1);
            Err(AppError::Internal("must not load stale response".into()))
        })
        .await;
        assert!(matches!(stale, Err(AppError::NotAuthenticated)));
        assert_eq!(lookup_count.get(), 0);
        assert!(session_guard(&state)
            .as_ref()
            .is_some_and(|session| session.actor == "new synthetic actor"));
        assert_eq!(state.generation(), 1);

        // A current response can still be returned using the unchanged policy.
        assert!(
            revalidate_generation_with(&state, state.generation(), || async {
                Ok(operation.config.clone())
            })
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn login_response_revalidation_accepts_effective_managed_policy_with_local_preferences() {
        let (state, operation) = response_fixture();
        let mut effective = operation.config.clone();
        // Simulates ConfigStore returning the same embedded organization fields
        // while theme/language have independently changed on disk.
        effective.theme = crate::services::config::Theme::Dark;
        effective.language = crate::services::config::Language::En;
        assert!(
            revalidate_generation_with(&state, state.generation(), || async { Ok(effective) })
                .await
                .is_ok()
        );
        assert!(session_guard(&state).is_some());
        assert_eq!(state.generation(), 0);
    }
}

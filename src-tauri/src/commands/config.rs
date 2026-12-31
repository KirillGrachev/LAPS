//! Configuration and connection diagnostics commands.

use tauri::State;
use tracing::info;
use url::Url;

use crate::error::AppError;
use crate::services::audit::{current_actor, AuditAction, AuditLogger};
use crate::services::config::{
    embedded::EmbeddedProfileInfo, AppConfig, ConfigStore, ConnectionIdentity, ConnectionTest,
    SaveConfigRequest,
};
use crate::state::AppState;

use super::{config_dir, run_blocking, write_audit, AdSession};

/// Load configuration. There are no credentials in the config at all -
/// login happens at startup and lives only in process memory.
#[tauri::command]
pub async fn load_config(state: State<'_, AppState>) -> Result<AppConfig, AppError> {
    let config_dir = config_dir(&state).to_path_buf();
    run_blocking(move || ConfigStore::load(&config_dir)).await
}

/// Save configuration (autosave from settings). Returns the final
/// configuration so the frontend syncs normalized values (trim, themes, flags).
/// Audit subject is the live session; before login it is the identifier of the
/// future authentication.
#[tauri::command]
pub async fn save_config(
    state: State<'_, AppState>,
    config: SaveConfigRequest,
) -> Result<AppConfig, AppError> {
    let audit_enabled = config.audit_enabled;
    let (previous, saved, actor) = {
        let _gate = state.connection_gate.lock().await;
        let config_dir = config_dir(&state).to_path_buf();
        let previous = {
            let dir = config_dir.clone();
            run_blocking(move || ConfigStore::load(&dir)).await?
        };
        let actor = {
            let guard = super::session_guard(&state);
            guard
                .as_ref()
                .map(|session| session.actor.clone())
                .unwrap_or_else(|| current_actor(true, None))
        };
        let saved = run_blocking(move || ConfigStore::save(&config_dir, config)).await?;
        // Never carry an authenticated password from one connection policy to
        // another. This revokes even a login which is still awaiting LDAP.
        if ConnectionIdentity::changed(&previous, &saved) {
            drop(state.invalidate_session());
            super::system::clear_clipboard_if_secret(&state);
        } else if state.revoke_mismatched_session(&saved) {
            super::system::clear_clipboard_if_secret(&state);
        }
        (previous, saved, actor)
    };

    // An unchanged save does not create a duplicate journal event.
    if previous == saved {
        return Ok(saved);
    }
    info!("Конфигурация сохранена");
    let transport = transport_type(&saved);
    let mut event = AuditLogger::event(
        actor,
        AuditAction::ConfigSaved,
        "connection-policy".into(),
        "OK",
    );
    event.details = Some(format!(
        "transport={transport}, verify_cert={}",
        !saved.allow_invalid_tls
    ));
    write_audit(&state, audit_enabled, event).await;
    Ok(saved)
}

/// Connection diagnostics: bind (session / SSO / anonymous), rootDSE,
/// a trial computer query. Available before login - the administrator can
/// set up the connection before the first authentication; the mode is marked
/// in the result (`authMode`).
#[tauri::command]
pub async fn test_ldap_connection(state: State<'_, AppState>) -> Result<ConnectionTest, AppError> {
    let session = AdSession::ungated(&state).await?;

    let auth_mode = session.auth_mode().as_str().to_string();
    let credentials = session.credentials()?;
    let result = crate::services::laps::test_connection(&credentials, &auth_mode).await;

    let event = connection_test_event(&session.actor, &auth_mode, &result);
    write_audit(&state, session.audit_enabled(), event).await;
    session.ensure_current(&state).await?;

    result
}

/// Minimal managed rollout metadata for the frontend: the profile name and
/// revision only (`null` for regular builds). Never exposes the embedded
/// configuration itself or credentials.
#[tauri::command]
pub async fn embedded_profile_meta() -> Result<Option<EmbeddedProfileInfo>, AppError> {
    run_blocking(move || Ok(crate::services::config::embedded::profile_meta())).await
}

/// Connection diagnostics retain the outcome, timing and mode without server
/// identities or free-form remote diagnostic text in the audit.
fn connection_test_event(
    actor: &str,
    auth_mode: &str,
    result: &Result<ConnectionTest, AppError>,
) -> crate::services::audit::AuditEvent {
    let (code, details) = match result {
        Ok(test) => (
            "OK",
            Some(format!(
                "bind_ms={}, mode={auth_mode}, server_identified={}",
                test.bind_ms,
                test.server_dns_name.is_some()
            )),
        ),
        Err(error) => (error.code(), None),
    };
    let mut event = AuditLogger::event(
        actor.to_string(),
        AuditAction::ConnectionTest,
        "ldap-connection".into(),
        code,
    );
    event.details = details;
    event
}

/// Computes the transport type from the LDAP configuration.
fn transport_type(config: &AppConfig) -> &'static str {
    let is_ldaps = Url::parse(config.ldap_url.trim())
        .map(|url| url.scheme() == "ldaps")
        .unwrap_or(false);
    if is_ldaps {
        "ldaps"
    } else if config.use_start_tls {
        "starttls"
    } else {
        "plain"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_audit_contains_no_raw_error_or_server_identity() {
        let marker = "SYNTHETIC-PRIVATE-MARKER";
        let failed = Err(AppError::LdapTls(format!("certificate: {marker}")));
        let event = connection_test_event("synthetic-actor", "account", &failed);
        assert_eq!(event.code, "LDAP_TLS");
        assert!(event.details.is_none());
        assert!(!serde_json::to_string(&event).unwrap().contains(marker));
        let success = Ok(ConnectionTest {
            bind_ms: 123,
            server_dns_name: Some(marker.into()),
            default_naming_context: Some(marker.into()),
            auth_mode: "account".into(),
        });
        let event = connection_test_event("synthetic-actor", "account", &success);
        assert!(event.details.as_deref().unwrap().contains("bind_ms=123"));
        assert!(!serde_json::to_string(&event).unwrap().contains(marker));
    }

    #[test]
    fn transport_type_for_ldaps_url() {
        let config = AppConfig {
            ldap_url: "ldaps://dc1.company.ru".to_string(),
            use_start_tls: false,
            ..Default::default()
        };
        assert_eq!(transport_type(&config), "ldaps");
    }

    #[test]
    fn transport_type_for_starttls() {
        let config = AppConfig {
            ldap_url: "ldap://dc1.company.ru".to_string(),
            use_start_tls: true,
            ..Default::default()
        };
        assert_eq!(transport_type(&config), "starttls");
    }

    #[test]
    fn transport_type_for_plain() {
        let config = AppConfig {
            ldap_url: "ldap://dc1.company.ru".to_string(),
            use_start_tls: false,
            ..Default::default()
        };
        assert_eq!(transport_type(&config), "plain");
    }

    #[test]
    fn embedded_profile_meta_command_matches_service() {
        let command = tauri::async_runtime::block_on(embedded_profile_meta()).expect("no error");
        assert_eq!(command, crate::services::config::embedded::profile_meta());
    }
}

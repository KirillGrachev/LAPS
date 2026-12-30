//! Login/logout commands: authentication at application startup.
//!
//! Security model (v2, "like old LAPS" but native):
//! * login happens on **every launch**: account and password are entered
//!   on the login screen and checked with a real LDAP-bind;
//! * optionally one-button login under the current Windows session
//!   (SASL GSSAPI/SSPI); fields are not required in that case;
//! * credentials are never persisted: the password lives only in process
//!   memory (`Zeroizing`) until logout or app close;
//! * input fields have no placeholder and disable WebView autofill.

use serde::Serialize;
use tauri::State;
use tracing::info;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::audit::{AuditAction, AuditLogger};
use crate::services::auth::authenticate;
use crate::services::config::{ensure_connection_config, ConfigStore, ConnectionIdentity};
use crate::state::{AppState, Session};

use super::system::clear_clipboard_if_secret;
use super::{
    config_dir, load_connection_config, revalidate_generation, run_blocking, session_guard,
    write_audit,
};

/// Session snapshot for the frontend (without the secret).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub actor: String,
    pub integrated: bool,
}

/// Authentication at application login.
///
/// * `sso = true`: SASL GSSAPI bind under the current Windows session
///   (Windows builds only); account arguments are ignored;
/// * otherwise: required `account` (DN / UPN / `DOMAIN\user`) and `password`,
///   simple bind; the secret stays only in process memory.
#[tauri::command(rename_all = "camelCase")]
pub async fn login(
    state: State<'_, AppState>,
    account: Option<String>,
    password: Option<Zeroizing<String>>,
    sso: Option<bool>,
) -> Result<SessionInfo, AppError> {
    let (config, identity, generation) = {
        let _gate = state.connection_gate.lock().await;
        // A new sign-in replaces the old authentication, even when the new
        // connection policy cannot be loaded or validated.
        if state.invalidate_session().is_some() {
            clear_clipboard_if_secret(&state);
        }
        let mut config = load_connection_config(&state).await?;
        if config.test_mode {
            return Err(AppError::NotAuthenticated);
        }
        let identity = ConnectionIdentity::from_config(&config)?;
        identity.apply(&mut config);
        ensure_connection_config(&config.ldap_url)?;
        (config, identity, state.generation())
    };

    let machine_name = std::env::var("COMPUTERNAME").ok().filter(|v| !v.is_empty());
    let outcome = authenticate(
        &config,
        account,
        password,
        sso.unwrap_or(false),
        machine_name,
    )
    .await?;

    {
        let _gate = state.connection_gate.lock().await;
        if state.generation() != generation {
            // A newer sign-in, logout or settings change canceled this bind.
            return Err(AppError::NotAuthenticated);
        }
        let latest = load_connection_config(&state)
            .await
            .map_err(|_| AppError::NotAuthenticated)?;
        if !identity.matches(&latest) {
            drop(state.invalidate_session());
            return Err(AppError::NotAuthenticated);
        }
        let mut guard = session_guard(&state);
        *guard = Some(Session {
            connection: identity,
            generation,
            actor: outcome.actor.clone(),
            integrated: outcome.integrated,
            account: outcome.account,
            password: outcome.password,
        });
    }

    info!(actor = %outcome.actor, integrated = outcome.integrated, "вход выполнен");
    write_audit(
        &state,
        config.audit_enabled,
        AuditLogger::event(
            outcome.actor.clone(),
            AuditAction::Login,
            outcome.actor.clone(),
            "OK",
        ),
    )
    .await;

    revalidate_generation(&state, generation).await?;

    Ok(SessionInfo {
        actor: outcome.actor,
        integrated: outcome.integrated,
    })
}

/// Logout: session and password are wiped from memory immediately.
#[tauri::command]
pub async fn logout(state: State<'_, AppState>) -> Result<(), AppError> {
    let actor = {
        let _gate = state.connection_gate.lock().await;
        let actor = state.invalidate_session().map(|session| session.actor);
        if actor.is_some() {
            clear_clipboard_if_secret(&state);
        }
        actor
    };
    if let Some(actor) = actor {
        let config_dir = config_dir(&state).to_path_buf();
        let audit_enabled = run_blocking(move || ConfigStore::load(&config_dir))
            .await
            .map(|config| config.audit_enabled)
            .unwrap_or(true);
        info!(actor = %actor, "выход выполнен");
        write_audit(
            &state,
            audit_enabled,
            AuditLogger::event(actor.clone(), AuditAction::Logout, actor, "OK"),
        )
        .await;
    }
    Ok(())
}

/// Current login session (`null` - not logged in). No audit: polling
/// the status is not a data operation.
#[tauri::command]
pub async fn session_status(state: State<'_, AppState>) -> Result<Option<SessionInfo>, AppError> {
    let _gate = state.connection_gate.lock().await;
    if session_guard(&state).is_none() {
        return Ok(None);
    }
    match load_connection_config(&state).await {
        Ok(_) => {}
        Err(AppError::NotAuthenticated) => return Ok(None),
        Err(error) => return Err(error),
    }
    let guard = session_guard(&state);
    Ok(guard.as_ref().map(|session| SessionInfo {
        actor: session.actor.clone(),
        integrated: session.integrated,
    }))
}

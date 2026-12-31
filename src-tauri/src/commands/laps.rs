//! LAPS commands: computer lookup with password, expiry reset/extension,
//! password-copy notification.
//!
//! Every operation is audited **here**, before the result is returned to the
//! frontend: the audit log is owned by the backend, not the UI, so it cannot
//! be bypassed by manipulating the interface.

use tauri::State;

use crate::error::AppError;
use crate::services::audit::{AuditAction, AuditLogger};
use crate::services::laps::{LapsInfo, RotationMode};
use crate::state::AppState;

use super::{write_audit, AdSession};

/// Look up a computer and read its LAPS password.
///
/// `query` - name (WS01), FQDN (ws01.company.ru) or IP address.
#[tauri::command(rename_all = "camelCase")]
pub async fn search_computer(
    state: State<'_, AppState>,
    query: String,
) -> Result<LapsInfo, AppError> {
    let session = AdSession::gated(&state).await?;

    let actor = session.actor.clone();
    let audit_enabled = session.audit_enabled();
    let credentials = session.credentials()?;
    let result = crate::services::laps::search_computer(&credentials, &query).await;

    match &result {
        Ok(info) => {
            let details = match info.decrypted {
                true => Some(format!(
                    "decrypted={}",
                    info.decrypt_method.as_deref().unwrap_or("unknown")
                )),
                false => match info.flavor {
                    crate::services::laps::LapsFlavor::WindowsEncrypted => {
                        Some("decrypt=unavailable".to_string())
                    }
                    _ => None,
                },
            };
            audit_ok(
                &state,
                audit_enabled,
                &actor,
                AuditAction::Search,
                &info.computer_name,
                info,
                details,
            )
            .await;
        }
        Err(e) => {
            audit_err(&state, audit_enabled, &actor, AuditAction::SearchFailed, e).await;
        }
    }
    session.ensure_current(&state).await?;
    result
}

/// Reset ("change now") or extend the LAPS password expiration.
///
/// * `dn` - the computer object DN from the `search_computer` result;
/// * `mode` - `"now"` (write the current moment: expiry is already past, the
///   agent changes the password on the next policy application) or `"at"`
///   (write a specific date);
/// * `localDateTime` - for mode `"at"`: naive local string
///   `YYYY-MM-DDTHH:MM[:SS]` from the datetime picker.
#[tauri::command(rename_all = "camelCase")]
pub async fn rotate_password(
    state: State<'_, AppState>,
    dn: String,
    mode: String,
    local_date_time: Option<String>,
) -> Result<LapsInfo, AppError> {
    let rotation = match mode.trim().to_ascii_lowercase().as_str() {
        "now" => RotationMode::Now,
        "at" => RotationMode::At(
            local_date_time
                .clone()
                .ok_or_else(|| AppError::Validation("Не передано значение даты".into()))?
                .trim()
                .to_string(),
        ),
        other => {
            return Err(AppError::Validation(format!(
                "Неизвестный режим сброса срока: {other:?} (ожидается \"now\" или \"at\")"
            )))
        }
    };
    if matches!(rotation, RotationMode::At(ref value) if value.trim().is_empty()) {
        return Err(AppError::Validation(
            "Для режима «указать дату» не передано значение даты".into(),
        ));
    }

    if dn.trim().is_empty() || !dn.chars().all(|c| !c.is_control()) {
        return Err(AppError::Validation(
            "DN не передан или содержит управляющие символы".into(),
        ));
    }

    let session = AdSession::gated(&state).await?;

    let actor = session.actor.clone();
    let audit_enabled = session.audit_enabled();
    let credentials = session.credentials()?;
    let result = crate::services::laps::rotate_password(&credentials, &dn, &rotation).await;

    match &result {
        Ok(info) => {
            let details = Some(match &rotation {
                RotationMode::Now => "reset-now".to_string(),
                RotationMode::At(value) => format!("set:{value}"),
            });
            audit_ok(
                &state,
                audit_enabled,
                &actor,
                AuditAction::Rotate,
                &info.computer_name,
                info,
                details,
            )
            .await;
        }
        Err(e) => {
            audit_err(&state, audit_enabled, &actor, AuditAction::RotateFailed, e).await;
        }
    }
    session.ensure_current(&state).await?;
    result
}

/// Record a password copy to the clipboard. The copy itself is performed by
/// the frontend (webview clipboard API), but the event is written to the
/// shared audit log - calling this command is required for audit completeness.
#[tauri::command(rename_all = "camelCase")]
pub async fn note_password_copied(
    state: State<'_, AppState>,
    computer_name: String,
) -> Result<(), AppError> {
    let session = AdSession::gated(&state).await?;
    write_audit(
        &state,
        session.audit_enabled(),
        AuditLogger::event(
            session.actor.clone(),
            AuditAction::Copy,
            computer_name,
            "OK",
        ),
    )
    .await;
    Ok(())
}

/// Audit success: single event constructor and log write.
///
/// The event base comes from [`AuditLogger::event`] (time, actor, action,
/// target and `"OK"` code); then the LAPS flavor from [`LapsInfo::flavor`] and
/// details are added. The password is never written to the log.
async fn audit_ok(
    state: &AppState,
    enabled: bool,
    actor: &str,
    action: AuditAction,
    target: &str,
    info: &LapsInfo,
    details: Option<String>,
) {
    let mut event = AuditLogger::event(actor.to_string(), action, target.to_string(), "OK");
    event.flavor = Some(info.flavor.audit_label().to_string());
    event.details = details;
    write_audit(state, enabled, event).await;
}

/// Failure events preserve the operation and machine-readable code, not raw
/// protocol diagnostics or the user-supplied DN/query.
fn failure_event(
    actor: &str,
    action: AuditAction,
    error: &AppError,
) -> crate::services::audit::AuditEvent {
    let target = match action {
        AuditAction::SearchFailed => "computer-lookup",
        AuditAction::RotateFailed => "computer-expiration",
        _ => "ldap-operation",
    };
    AuditLogger::event(actor.to_string(), action, target.to_string(), error.code())
}

async fn audit_err(
    state: &AppState,
    enabled: bool,
    actor: &str,
    action: AuditAction,
    error: &AppError,
) {
    write_audit(state, enabled, failure_event(actor, action, error)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_operation_audit_does_not_store_raw_diagnostic() {
        let error = AppError::LdapProtocol(
            "SYNTHETIC-PRIVATE-MARKER ldaps://demo.invalid CN=private".into(),
        );
        for action in [AuditAction::SearchFailed, AuditAction::RotateFailed] {
            let event = failure_event("synthetic-actor", action, &error);
            let serialized = serde_json::to_string(&event).unwrap();
            assert_eq!(event.code, "LDAP_PROTOCOL");
            assert!(event.details.is_none());
            assert!(!serialized.contains("SYNTHETIC-PRIVATE-MARKER"));
            assert!(!serialized.contains("ldaps://"));
            assert!(!serialized.contains("CN="));
        }
    }
}

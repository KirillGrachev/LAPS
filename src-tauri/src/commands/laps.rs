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
                        let reason = info.decrypt_error.as_deref().unwrap_or("unknown");
                        Some(truncate_details(&format!("decrypt=unavailable: {reason}")))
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
            audit_err(
                &state,
                audit_enabled,
                &actor,
                AuditAction::SearchFailed,
                query.trim(),
                e,
            )
            .await;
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

    let target = match &result {
        Ok(info) => info.computer_name.clone(),
        Err(_) => dn.clone(),
    };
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
                &target,
                info,
                details,
            )
            .await;
        }
        Err(e) => {
            audit_err(
                &state,
                audit_enabled,
                &actor,
                AuditAction::RotateFailed,
                &target,
                e,
            )
            .await;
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

/// Details for the audit log: a single line of bounded length (LDAP error
/// texts can be several hundred characters long).
///
/// Single-pass truncation with a counter: `result.chars().count()` in the old
/// variant recounted the whole string on every iteration - O(n²) on long
/// texts. The `len` counter equals the number of appended characters, so the
/// `count >= MAX_LEN` conditions are identical to the previous ones and the
/// semantics are preserved.
fn truncate_details(message: &str) -> String {
    const MAX_LEN: usize = 300;
    let mut result = String::new();
    let mut len = 0;
    for c in message.chars() {
        if len >= MAX_LEN {
            break;
        }
        if !c.is_control() {
            result.push(c);
            len += 1;
        }
    }
    if len >= MAX_LEN {
        result.push('…');
    }
    result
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

/// Audit failure: code from the typed [`AppError`] and truncated text.
///
/// The event base is [`AuditLogger::event`] with [`AppError::code`], details
/// are [`truncate_details`] applied to the [`AppError`] text; the password is
/// never written to the log.
async fn audit_err(
    state: &AppState,
    enabled: bool,
    actor: &str,
    action: AuditAction,
    target: &str,
    error: &AppError,
) {
    let mut event = AuditLogger::event(actor.to_string(), action, target.to_string(), error.code());
    event.details = Some(truncate_details(&error.to_string()));
    write_audit(state, enabled, event).await;
}

#[cfg(test)]
mod tests {
    use super::truncate_details;

    #[test]
    fn truncates_long_details_to_single_line() {
        let long = "ошибка ".repeat(100);
        let truncated = truncate_details(&long);
        assert!(truncated.chars().count() <= 301);
        assert!(!truncated.contains('\n'));
        assert!(truncate_details("коротко\nмногострочно").contains("коротко"));
        assert!(!truncate_details("коротко\nмногострочно").contains('\n'));
    }
}

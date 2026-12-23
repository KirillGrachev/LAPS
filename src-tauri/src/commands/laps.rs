//! Команды LAPS: поиск компьютера с паролем, сброс/продление срока,
//! отметка о копировании пароля.
//!
//! Каждая операция журналируется **здесь**, до возврата результата во
//! фронтенд: журнал аудита ведёт бэкенд, а не UI (его нельзя обойти
//! манипуляциями в интерфейсе).

use tauri::State;

use crate::error::AppError;
use crate::services::audit::{AuditAction, AuditLogger};
use crate::services::laps::{LapsInfo, RotationMode};
use crate::state::AppState;

use super::{write_audit, AdSession};

/// Поиск компьютера и чтение пароля LAPS.
///
/// `query` - имя (WS01), FQDN (ws01.company.ru) или IP-адрес.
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
    result
}

/// Сброс («сменить сейчас») или продление срока истечения пароля LAPS.
///
/// * `dn` - DN объекта компьютера из результата `search_computer`;
/// * `mode` - `"now"` (записать текущий момент: срок уже наступил, агент
///   сменит пароль при следующем применении политики) или `"at"` (записать
///   конкретную дату);
/// * `localDateTime` - для режима `"at"`: наивная локальная строка
///   `YYYY-MM-DDTHH:MM[:SS]` из datetime-пикера.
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
    result
}

/// Отметка о копировании пароля в буфер обмена. Копирование выполняет
/// фронтенд (clipboard API webview), но событие пишется в общий журнал -
/// вызов этой команды обязателен для полноты аудита.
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

/// Подробности для журнала: одна строка ограниченной длины
/// (тексты LDAP-ошибок бывают многосотнезнаковыми).
///
/// Обрезка в один проход со счётчиком: `result.chars().count()` в старом
/// варианте пересчитывал всю строку на каждой итерации - O(n²) на длинных
/// текстах. Счётчик `len` равен числу добавленных символов, так что
/// условия «count >= MAX_LEN» идентичны прежним и семантика сохранена.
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

/// Аудит-успех: единый конструктор события и записи в журнал.
///
/// Основа события берётся из [`AuditLogger::event`] (время, субъект,
/// действие, цель и код `"OK"`); затем добавляется вариант LAPS из
/// [`LapsInfo::flavor`] и подробности. Пароль не попадает в журнал.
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

/// Аудит-отказ: код из типизированной [`AppError`] и срезанный текст.
///
/// Основа события - [`AuditLogger::event`] с кодом [`AppError::code`],
/// подробности - [`truncate_details`] от текст [`AppError`]; пароль не
/// попадает в журнал.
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

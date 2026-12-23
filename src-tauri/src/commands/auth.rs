//! Команды входа и выхода: аутентификация при запуске приложения.
//!
//! Модель безопасности второй версии («как в старом LAPS», но нативно):
//! * вход выполняется **при каждом запуске**: учётная запись и пароль
//!   вводятся на экране входа и проверяются настоящим LDAP-bind;
//! * опционально - вход одной кнопкой под текущей сессией Windows
//!   (SASL GSSAPI/SSPI): для этого случая поля не нужны;
//! * учётные данные нигде не сохраняются: пароль живёт только в памяти
//!   процесса (`Zeroizing`) до выхода или закрытия приложения;
//! * поля ввода не содержат подсказок (placeholder) и отключают
//!   автозаполнение WebView.

use serde::Serialize;
use tauri::State;
use tracing::info;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::audit::{AuditAction, AuditLogger};
use crate::services::auth::authenticate;
use crate::services::config::{ensure_connection_config, ConfigStore};
use crate::state::{AppState, Session};

use super::system::clear_clipboard_if_secret;
use super::{config_dir, run_blocking, session_guard, write_audit};

/// Снимок сессии для фронтенда (без секрета).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub actor: String,
    pub integrated: bool,
}

/// Аутентификация при входе в приложение.
///
/// * `sso = true`: SASL GSSAPI bind под текущей сессией Windows
///   (только Windows-сборки); аргументы учётки игнорируются;
/// * иначе: обязательные `account` (DN / UPN / `DOMAIN\user`) и `password`,
///   простой bind; секрет остаётся только в памяти процесса.
#[tauri::command(rename_all = "camelCase")]
pub async fn login(
    state: State<'_, AppState>,
    account: Option<String>,
    password: Option<Zeroizing<String>>,
    sso: Option<bool>,
) -> Result<SessionInfo, AppError> {
    let config_dir = config_dir(&state).to_path_buf();
    let config = run_blocking(move || ConfigStore::load(&config_dir)).await?;
    ensure_connection_config(&config.ldap_url)?;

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
        let mut guard = session_guard(&state);
        *guard = Some(Session {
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

    Ok(SessionInfo {
        actor: outcome.actor,
        integrated: outcome.integrated,
    })
}

/// Выход: сессия и пароль стираются из памяти немедленно.
#[tauri::command]
pub async fn logout(state: State<'_, AppState>) -> Result<(), AppError> {
    let taken = {
        let mut guard = session_guard(&state);
        guard.take()
    };
    if let Some(session) = taken {
        // Секрет мог остаться в буфере обмена: стираем сразу после взятия
        // сессии, до загрузки конфига и записи аудита.
        clear_clipboard_if_secret(&state);
        let config_dir = config_dir(&state).to_path_buf();
        let audit_enabled = run_blocking(move || ConfigStore::load(&config_dir))
            .await
            .map(|config| config.audit_enabled)
            .unwrap_or(true);
        info!(actor = %session.actor, "выход выполнен");
        write_audit(
            &state,
            audit_enabled,
            AuditLogger::event(
                session.actor.clone(),
                AuditAction::Logout,
                session.actor,
                "OK",
            ),
        )
        .await;
    }
    Ok(())
}

/// Текущая сессия входа (`null` - вход не выполнен). Без аудита: опрос
/// статуса не является операцией с данными.
#[tauri::command]
pub async fn session_status(state: State<'_, AppState>) -> Result<Option<SessionInfo>, AppError> {
    let guard = session_guard(&state);
    Ok(guard.as_ref().map(|session| SessionInfo {
        actor: session.actor.clone(),
        integrated: session.integrated,
    }))
}

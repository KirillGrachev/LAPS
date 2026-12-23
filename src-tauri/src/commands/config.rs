//! Команды конфигурации и диагностики подключения.

use tauri::State;
use tracing::info;

use crate::error::AppError;
use crate::services::audit::{current_actor, AuditAction, AuditLogger};
use crate::services::config::{AppConfig, ConfigStore, ConnectionTest, SaveConfigRequest};
use crate::state::AppState;

use super::{config_dir, run_blocking, write_audit, AdSession};

/// Загрузка конфигурации. Учётных данных в конфигурации нет вовсе -
/// вход выполняется при запуске и живёт только в памяти процесса.
#[tauri::command]
pub async fn load_config(state: State<'_, AppState>) -> Result<AppConfig, AppError> {
    let config_dir = config_dir(&state).to_path_buf();
    run_blocking(move || ConfigStore::load(&config_dir)).await
}

/// Сохранение конфигурации (автосохранение из настроек). Возвращает
/// итоговую конфигурацию, чтобы фронтенд синхронизировал нормализованные
/// значения (trim, темы, флаги).
/// Субъект аудита - живая сессия, а до входа - идентификатор будущей аутентификации.
#[tauri::command]
pub async fn save_config(
    state: State<'_, AppState>,
    config: SaveConfigRequest,
) -> Result<AppConfig, AppError> {
    let config_dir = config_dir(&state).to_path_buf();
    let audit_enabled = config.audit_enabled;
    let previous = {
        let dir = config_dir.clone();
        run_blocking(move || ConfigStore::load(&dir)).await?
    };
    let saved = run_blocking(move || ConfigStore::save(&config_dir, config)).await?;

    // Автосохранение может прийти дважды с тем же состоянием (например,
    // переключатель + отложенный debounce). Не плодим одинаковые события.
    // Включение/выключение тестового режима - значимое изменение, его пишем.
    if previous == saved {
        return Ok(saved);
    }

    info!("конфигурация сохранена");
    let actor = {
        let guard = super::session_guard(&state);
        match guard.as_ref() {
            Some(session) => session.actor.clone(),
            None => current_actor(true, None),
        }
    };
    let transport = transport_type(&saved);
    let mut event = AuditLogger::event(
        actor,
        AuditAction::ConfigSaved,
        saved.ldap_url.clone(),
        "OK",
    );
    event.details = Some(format!(
        "transport={transport}, verify_cert={}",
        !saved.allow_invalid_tls
    ));
    write_audit(&state, audit_enabled, event).await;
    Ok(saved)
}

/// Диагностика подключения: bind (сессия / SSO / анонимно), rootDSE,
/// пробная выборка компьютеров. Доступна до входа - администратор может
/// настроить подключение до первой аутентификации; режим помечается
/// в результате (`authMode`).
#[tauri::command]
pub async fn test_ldap_connection(state: State<'_, AppState>) -> Result<ConnectionTest, AppError> {
    let session = AdSession::ungated(&state).await?;

    let auth_mode = session.auth_mode().as_str().to_string();
    let credentials = session.credentials()?;
    let result = crate::services::laps::test_connection(&credentials, &auth_mode).await;

    let (code, details) = match &result {
        Ok(test) => (
            "OK".to_string(),
            format!(
                "bind {} мс ({}), сервер: {}",
                test.bind_ms,
                auth_mode,
                test.server_dns_name.as_deref().unwrap_or("?")
            ),
        ),
        Err(e) => (e.code().to_string(), truncate_for_log(&e.to_string())),
    };
    let mut event = AuditLogger::event(
        session.actor.clone(),
        AuditAction::ConnectionTest,
        session.config.ldap_url.clone(),
        code,
    );
    event.details = Some(details);
    write_audit(&state, session.audit_enabled(), event).await;

    result
}

/// Однострочная выжимка сообщения для журнала.
fn truncate_for_log(message: &str) -> String {
    const MAX_LEN: usize = 200;
    let mut result = String::with_capacity(MAX_LEN + 1);
    let mut count = 0usize;
    for c in message.chars() {
        if count >= MAX_LEN {
            break;
        }
        if !c.is_control() {
            result.push(c);
            count += 1;
        }
    }
    if count >= MAX_LEN {
        result.push('…');
    }
    result
}

/// Вычисляет тип транспорта по конфигурации LDAP.
fn transport_type(config: &AppConfig) -> &'static str {
    if config.ldap_url.starts_with("ldaps://") {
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
    fn truncates_long_message_to_single_line() {
        let long = "ошибка ".repeat(100);
        let truncated = truncate_for_log(&long);
        assert!(truncated.chars().count() <= 201);
        assert!(!truncated.contains('\n'));
        assert!(truncate_for_log("коротко\nмногострочно").contains("коротко"));
        assert!(!truncate_for_log("коротко\nмногострочно").contains('\n'));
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
}

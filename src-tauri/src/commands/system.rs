//! Системные команды: сведения об окружении, открытие внешних ссылок.

use std::path::PathBuf;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::audit::current_actor;
use crate::services::config::ConfigStore;
use crate::state::AppState;

use super::{run_blocking, AdSession};

/// Запись в буфер обмена нативно, без разрешений WebView.
///
/// В обычном режиме доступна только после входа. В тестовом режиме сессия
/// живёт во фронтенде, поэтому backend-сессии нет, но демо-пароль всё равно
/// пишется в настоящий буфер через Rust, а не через Web Clipboard API.
/// Значение запоминается в `AppState`, чтобы очистить буфер при закрытии
/// приложения, если таймер автоочистки не успел.
#[tauri::command]
pub async fn write_clipboard_text(
    state: State<'_, AppState>,
    text: String,
) -> Result<(), AppError> {
    ensure_clipboard_write_allowed(&state).await?;
    if let Ok(mut guard) = state.clipboard_secret.lock() {
        *guard = Some(Zeroizing::new(text.clone()));
    }
    let result = run_blocking(move || {
        let mut clipboard = arboard::Clipboard::new()
            .map_err(|e| AppError::Internal(format!("буфер обмена недоступен: {e}")))?;
        clipboard
            .set_text(text)
            .map_err(|e| AppError::Internal(format!("не удалось записать буфер обмена: {e}")))
    })
    .await;
    if result.is_err() {
        if let Ok(mut guard) = state.clipboard_secret.lock() {
            *guard = None;
        }
    }
    result
}

/// Проверка права записи в буфер: в обычном режиме - только после входа,
/// в тестовом режиме сессии нет, но запись разрешена.
async fn ensure_clipboard_write_allowed(state: &AppState) -> Result<(), AppError> {
    let config_dir = state.config_dir.clone();
    let test_mode = run_blocking(move || ConfigStore::load(&config_dir))
        .await?
        .test_mode;
    if !test_mode {
        let _session = AdSession::gated(state).await?;
    }
    Ok(())
}

/// Очищает буфер обмена, только если там лежит ожидаемое значение.
///
/// Наружу не отдаётся содержимое буфера: WebView узнаёт лишь факт очистки.
/// Сессия не требуется, чтобы очистка работала при выходе и потере сессии.
#[tauri::command]
pub async fn clear_clipboard_if_equals(
    state: State<'_, AppState>,
    expected: String,
) -> Result<bool, AppError> {
    let cleared = run_blocking(move || {
        let mut clipboard = arboard::Clipboard::new()
            .map_err(|e| AppError::Internal(format!("буфер обмена недоступен: {e}")))?;
        match clipboard.get_text() {
            Ok(current) if current == expected => {
                clipboard.set_text(String::new()).map_err(|e| {
                    AppError::Internal(format!("не удалось очистить буфер обмена: {e}"))
                })?;
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(arboard::Error::ContentNotAvailable) => Ok(false),
            Err(e) => Err(AppError::Internal(format!(
                "не удалось прочитать буфер обмена: {e}"
            ))),
        }
    })
    .await?;
    if cleared {
        if let Ok(mut guard) = state.clipboard_secret.lock() {
            *guard = None;
        }
    }
    Ok(cleared)
}

/// Синхронная очистка при закрытии окна: таймер JS уже не успеет.
///
/// Если буфер не удалось прочитать, не трогаем ни буфер, ни секрет: очистка
/// будет повторена при следующем закрытии окна - иначе секрет остался бы в
/// буфере навсегда, а мы об этом узнали бы только по ошибке чтения.
pub fn clear_clipboard_if_secret(state: &AppState) {
    let Ok(mut guard) = state.clipboard_secret.lock() else {
        return;
    };
    let Some(secret) = guard.as_ref() else {
        return;
    };
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return;
    };
    match clipboard.get_text() {
        Ok(current) if current == secret.as_str() => {
            let _ = clipboard.set_text(String::new());
            *guard = None;
        }
        // В буфере другое значение: чистить нечего, секрет больше не нужен.
        Ok(_) => *guard = None,
        // Буфер недоступен: секрет оставляем, очистка повторится при выходе.
        Err(_) => {}
    }
}

/// Собирает папку диагностики: app-логи, audit-логи, конфиг без секретов.
#[tauri::command]
pub async fn collect_diagnostics(app: AppHandle) -> Result<String, AppError> {
    let state = app.state::<AppState>();
    let config_dir = state.config_dir.clone();

    let target = run_blocking(move || -> Result<PathBuf, AppError> {
        let target = config_dir.join(format!(
            "diagnostics-{}",
            crate::services::laps::time::archive_stamp_local()
        ));
        std::fs::create_dir_all(&target)?;
        // Проблемы со сбором не должны ломать весь отчёт: фиксируем их и
        // прикладываем отдельным файлом, чтобы инженер видел неполноту.
        let mut copy_errors: Vec<String> = Vec::new();
        for name in ["config.json", "window.json"] {
            let source = config_dir.join(name);
            if source.is_file() {
                if let Err(e) = std::fs::copy(&source, target.join(name)) {
                    copy_errors.push(format!("{}: {e}", source.display()));
                }
            }
        }
        match std::fs::read_dir(config_dir.join("logs")) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    if entry.path().is_file() {
                        if let Err(e) = std::fs::copy(entry.path(), target.join(entry.file_name()))
                        {
                            copy_errors.push(format!("{}: {e}", entry.path().display()));
                        }
                    }
                }
            }
            Err(e) => copy_errors.push(format!("logs: {e}")),
        }
        if !copy_errors.is_empty() {
            let _ = std::fs::write(
                target.join("errors.txt"),
                format!("Ошибки сборки диагностики:\n{}", copy_errors.join("\n")),
            );
        }
        std::fs::write(
            target.join("environment.txt"),
            format!(
                "KMAruda LAPS {}\nOS: {}\nARCH: {}\n",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
        )?;
        Ok(target)
    })
    .await?;

    let path = target.to_string_lossy().into_owned();
    let _ = app.opener().open_path(path.clone(), None::<String>);
    Ok(path)
}

/// Сведения об окружении для вкладки «О программе» и статусной панели.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppEnvironment {
    /// Версия приложения (из Cargo.toml).
    pub version: String,
    pub os: String,
    pub arch: String,
    /// Доступна ли интегрированная аутентификация текущей сессии
    /// (только Windows-сборки).
    pub integrated_auth_available: bool,
    /// Текущий пользователь Windows (`DOMAIN\user@MACHINE`) - подсказка
    /// инженеру: под какой учёткой идут запросы к AD в режиме SSO.
    pub windows_identity: String,
}

#[tauri::command]
pub fn app_environment() -> Result<AppEnvironment, AppError> {
    Ok(AppEnvironment {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        integrated_auth_available: cfg!(windows),
        windows_identity: current_actor(true, None),
    })
}

/// Схемы URL, которые разрешено открывать во внешней программе.
/// Всё остальное (file:, javascript:, произвольные exe-схемы) отклоняется.
const ALLOWED_SCHEMES: [&str; 3] = ["http", "https", "mailto"];

/// Открывает URL во внешней программе (браузер, почтовый клиент).
///
/// Реализовано через прямой запуск OS-хелпера **без командной оболочки**,
/// поэтому shell-инъекции через содержимое URL невозможны; схема и символы
/// дополнительно валидируются по allow-list.
#[tauri::command]
pub fn open_external(url: String) -> Result<(), AppError> {
    validate_external_url(&url)?;

    #[cfg(target_os = "windows")]
    let (program, prefix): (&str, Option<&str>) = ("rundll32", Some("url.dll,FileProtocolHandler"));
    #[cfg(target_os = "macos")]
    let (program, prefix): (&str, Option<&str>) = ("open", None);
    #[cfg(all(unix, not(target_os = "macos")))]
    let (program, prefix): (&str, Option<&str>) = ("xdg-open", None);

    let mut command = std::process::Command::new(program);
    if let Some(prefix) = prefix {
        command.arg(prefix);
    }
    command.arg(&url);

    command
        .spawn()
        .map_err(|e| AppError::Internal(format!("не удалось открыть ссылку ({program}): {e}")))?;
    Ok(())
}

fn validate_external_url(url: &str) -> Result<(), AppError> {
    const MAX_LEN: usize = 2048;

    if url.len() > MAX_LEN {
        return Err(AppError::Validation("Ссылка слишком длинная".into()));
    }
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\'')
    {
        return Err(AppError::Validation(
            "Ссылка содержит недопустимые символы".into(),
        ));
    }
    let scheme = url
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .or_else(|| url.split_once(':').map(|(scheme, _)| scheme))
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| AppError::Validation("Ссылка без схемы".into()))?;

    if !ALLOWED_SCHEMES.contains(&scheme.as_str()) {
        return Err(AppError::Validation(format!(
            "Схема «{scheme}» не разрешена к открытию"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_external_url;
    use crate::error::AppError;

    #[test]
    fn allows_http_https_mailto() {
        assert!(validate_external_url("https://github.com").is_ok());
        assert!(validate_external_url("http://intranet.company.ru/laps").is_ok());
        assert!(validate_external_url("mailto:help@company.ru").is_ok());
    }

    #[test]
    fn rejects_dangerous_schemes_and_chars() {
        for bad in [
            "file:///C:/Windows/system32",
            "javascript:alert(1)",
            "https://ok.ru/a b",
            "https://ok.ru\"&calc.exe",
            "ftp://host",
            "no-scheme",
            &format!("https://{}", "x".repeat(3000)),
        ] {
            assert!(
                matches!(validate_external_url(bad), Err(AppError::Validation(_))),
                "ожидался отказ для {bad:?}"
            );
        }
    }
}

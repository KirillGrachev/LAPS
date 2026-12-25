//! System commands: environment info, opening external links.

use std::path::PathBuf;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_opener::OpenerExt;
use url::Url;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::audit::current_actor;
use crate::services::config::ConfigStore;
use crate::state::AppState;

use super::{run_blocking, AdSession};

/// Writes to the clipboard natively, without WebView permissions.
///
/// In normal mode this is available only after sign-in. In test mode the
/// session lives in the frontend, so there is no backend session, but the
/// demo password still goes into the real clipboard via Rust, not the Web
/// Clipboard API. The value is remembered in `AppState` so the clipboard can
/// be cleared on app close if the auto-clear timer did not run in time.
#[tauri::command]
pub async fn write_clipboard_text(
    state: State<'_, AppState>,
    text: String,
) -> Result<(), AppError> {
    ensure_clipboard_write_allowed(&state).await?;
    let text = Zeroizing::new(text);
    if let Ok(mut guard) = state.clipboard_secret.write() {
        *guard = Some(text.clone());
    }
    let result = run_blocking(move || set_clipboard_text(text.as_str())).await;
    if result.is_err() {
        if let Ok(mut guard) = state.clipboard_secret.write() {
            *guard = None;
        }
    }
    result
}

/// Writes text to the clipboard.
///
/// On Windows the password must not be kept in clipboard history or the
/// Windows cloud clipboard, so the text is set via Win32 together with the
/// special formats that disable these features. On other platforms arboard is
/// used (the Windows build is the primary one).
#[cfg(windows)]
fn set_clipboard_text(text: &str) -> Result<(), AppError> {
    set_clipboard_text_private(text)
}

#[cfg(not(windows))]
fn set_clipboard_text(text: &str) -> Result<(), AppError> {
    let mut clipboard = arboard::Clipboard::new()
        .map_err(|e| AppError::Internal(format!("буфер обмена недоступен: {e}")))?;
    clipboard
        .set_text(text.to_owned())
        .map_err(|e| AppError::Internal(format!("не удалось записать буфер обмена: {e}")))
}

/// Win32 text write that disables history and cloud sync.
#[cfg(windows)]
fn set_clipboard_text_private(text: &str) -> Result<(), AppError> {
    use windows::core::w;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW,
    };

    // Another process may temporarily hold the clipboard open, so retry a few
    // short times instead of blocking the window's main thread.
    let mut opened = false;
    for _ in 0..10 {
        if unsafe { OpenClipboard(None).is_ok() } {
            opened = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    if !opened {
        return Err(AppError::Internal("буфер обмена недоступен".into()));
    }

    let result = (|| -> Result<(), AppError> {
        unsafe {
            EmptyClipboard()
                .map_err(|e| AppError::Internal(format!("не удалось очистить буфер: {e}")))?;

            // DWORD 0 means do not include in history/cloud; Exclude... tells
            // clipboard monitors to skip the whole format set.
            for (name, value) in [
                (w!("CanIncludeInClipboardHistory"), 0u32),
                (w!("CanUploadToCloudClipboard"), 0u32),
                (w!("ExcludeClipboardContentFromMonitorProcessing"), 1u32),
            ] {
                let format = RegisterClipboardFormatW(name);
                if format == 0 {
                    return Err(AppError::Internal(
                        "не удалось зарегистрировать служебный формат буфера".into(),
                    ));
                }
                set_clipboard_dword(format, value)?;
            }

            set_clipboard_text_raw(text)
        }
    })();

    // CloseClipboard is required after a successful OpenClipboard, and on error too.
    let _ = unsafe { CloseClipboard() };
    result
}

/// Puts a DWORD value of a registered format onto the clipboard.
#[cfg(windows)]
unsafe fn set_clipboard_dword(format: u32, value: u32) -> Result<(), AppError> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::SetClipboardData;
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    let hglobal = GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of::<u32>())
        .map_err(|e| AppError::Internal(format!("буфер обмена: {e}")))?;
    let ptr = GlobalLock(hglobal);
    if ptr.is_null() {
        let _ = GlobalFree(Some(hglobal));
        return Err(AppError::Internal("буфер обмена: нет памяти".into()));
    }
    std::ptr::write(ptr.cast::<u32>(), value);
    // For GMEM_MOVEABLE a zero GlobalUnlock result is not necessarily an error.
    let _ = GlobalUnlock(hglobal);
    if let Err(e) = SetClipboardData(format, Some(HANDLE(hglobal.0))) {
        let _ = GlobalFree(Some(hglobal));
        return Err(AppError::Internal(format!("буфер обмена: {e}")));
    }
    Ok(())
}

/// Puts text into CF_UNICODETEXT; the temporary UTF-16 buffer is zeroized.
#[cfg(windows)]
unsafe fn set_clipboard_text_raw(text: &str) -> Result<(), AppError> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::SetClipboardData;
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows::Win32::System::Ole::CF_UNICODETEXT;

    let wide: Zeroizing<Vec<u16>> = Zeroizing::new(
        text.encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>(),
    );
    let bytes = wide.len() * std::mem::size_of::<u16>();
    let hglobal = GlobalAlloc(GMEM_MOVEABLE, bytes)
        .map_err(|e| AppError::Internal(format!("буфер обмена: {e}")))?;
    let ptr = GlobalLock(hglobal);
    if ptr.is_null() {
        let _ = GlobalFree(Some(hglobal));
        return Err(AppError::Internal("буфер обмена: нет памяти".into()));
    }
    std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr.cast::<u16>(), wide.len());
    let _ = GlobalUnlock(hglobal);
    if let Err(e) = SetClipboardData(u32::from(CF_UNICODETEXT.0), Some(HANDLE(hglobal.0))) {
        let _ = GlobalFree(Some(hglobal));
        return Err(AppError::Internal(format!("буфер обмена: {e}")));
    }
    Ok(())
}

/// Clipboard write permission check: in normal mode only after sign-in;
/// in test mode there is no session, but writing is allowed.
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

/// Clears the clipboard only if the expected value is currently there.
///
/// The clipboard content is not exposed: the WebView learns only that a clear
/// happened. No session is required so clearing works on sign-out and on
/// session loss.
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
        if let Ok(mut guard) = state.clipboard_secret.write() {
            *guard = None;
        }
    }
    Ok(cleared)
}

/// Synchronous clear on window close: the JS timer will not make it in time.
///
/// If the clipboard cannot be read, neither the clipboard nor the secret is
/// touched: the clear will be retried on the next window close - otherwise the
/// secret would stay in the clipboard forever and we would only learn of it
/// from the read error.
pub fn clear_clipboard_if_secret(state: &AppState) {
    // Drop the read guard before the write: std RwLock does not support
    // read->write upgrade, and holding it across the clipboard operation
    // would deadlock.
    let should_clear = {
        let Ok(guard) = state.clipboard_secret.read() else {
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
                true
            }
            // Clipboard holds a different value: nothing to clear, the secret is no longer needed.
            Ok(_) => true,
            // Clipboard unavailable: keep the secret, the clear will be retried on sign-out.
            Err(_) => false,
        }
    };
    if should_clear {
        if let Ok(mut guard) = state.clipboard_secret.write() {
            *guard = None;
        }
    }
}

/// Builds a diagnostics folder: app logs, audit logs, config without secrets.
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
        // Collection problems must not break the whole report: record them and
        // attach a separate file so the engineer sees the incompleteness.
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

/// Environment info for the "About" tab and status bar.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppEnvironment {
    /// App version (from Cargo.toml).
    pub version: String,
    pub os: String,
    pub arch: String,
    /// Whether integrated authentication is available for the current session
    /// (Windows builds only).
    pub integrated_auth_available: bool,
    /// Current Windows user (`DOMAIN\user@MACHINE`) - a hint for the engineer:
    /// which account AD requests use in SSO mode.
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

/// URL schemes allowed to open in an external program.
/// Everything else (file:, javascript:, arbitrary exe schemes) is rejected.
const ALLOWED_SCHEMES: [&str; 3] = ["http", "https", "mailto"];

/// Opens a URL in an external program (browser, mail client).
///
/// Implemented by directly spawning the OS helper **without a shell**, so
/// shell injection via the URL content is impossible; the scheme and characters
/// are additionally validated against an allow-list. The opener receives the
/// normalized URL produced by validation, never the raw caller-supplied string.
#[tauri::command]
pub fn open_external(url: String) -> Result<(), AppError> {
    let normalized = validate_external_url(&url)?;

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
    command.arg(&normalized);

    command
        .spawn()
        .map_err(|e| AppError::Internal(format!("не удалось открыть ссылку ({program}): {e}")))?;
    Ok(())
}

/// Validates a caller-supplied URL against the allow-list and returns the
/// normalized form produced by the WHATWG parser. Callers must hand the opener
/// the returned string, not the original input.
fn validate_external_url(url: &str) -> Result<String, AppError> {
    const MAX_LEN: usize = 2048;

    if url.len() > MAX_LEN {
        return Err(AppError::Validation("Ссылка слишком длинная".into()));
    }
    // Checked before parsing: the WHATWG parser strips \t\n\r, so a
    // post-parse check would never see them.
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\'')
    {
        return Err(AppError::Validation(
            "Ссылка содержит недопустимые символы".into(),
        ));
    }
    let parsed = Url::parse(url).map_err(|_| AppError::Validation("Ссылка без схемы".into()))?;
    let scheme = parsed.scheme();

    if !ALLOWED_SCHEMES.contains(&scheme) {
        return Err(AppError::Validation(format!(
            "Схема «{scheme}» не разрешена к открытию"
        )));
    }

    // Credentials in userinfo are never acceptable for any allowed scheme.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::Validation(
            "Ссылка не должна содержать логин или пароль".into(),
        ));
    }

    match scheme {
        "http" | "https" if parsed.host().is_none() => {
            return Err(AppError::Validation("Ссылка без хоста".into()));
        }
        "mailto" => {
            // mailto carries an address in the path, never an authority.
            if parsed.host().is_some() || parsed.port().is_some() {
                return Err(AppError::Validation(
                    "mailto-ссылка не должна содержать адрес сервера".into(),
                ));
            }
            if parsed.path().is_empty() {
                return Err(AppError::Validation("mailto-ссылка без адреса".into()));
            }
            if parsed.fragment().is_some() {
                return Err(AppError::Validation(
                    "mailto-ссылка не должна содержать фрагмент".into(),
                ));
            }
        }
        _ => {}
    }

    Ok(parsed.as_str().to_string())
}

#[cfg(test)]
mod tests {
    use super::validate_external_url;
    use crate::error::AppError;

    #[test]
    fn rejects_userinfo_for_all_schemes() {
        for bad in [
            "https://user@github.com",
            "https://user:pass@github.com",
            "http://admin@host",
        ] {
            assert!(
                matches!(validate_external_url(bad), Err(AppError::Validation(_))),
                "ожидался отказ для {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_mailto_with_authority_or_empty() {
        for bad in ["mailto://user:pass@host/x", "mailto://host", "mailto:"] {
            assert!(
                matches!(validate_external_url(bad), Err(AppError::Validation(_))),
                "ожидался отказ для {bad:?}"
            );
        }
    }

    #[test]
    fn allows_mailto_without_authority_and_preserves_query() {
        assert_eq!(
            validate_external_url("mailto:help@company.ru").unwrap(),
            "mailto:help@company.ru"
        );
        assert_eq!(
            validate_external_url("mailto:help@company.ru?subject=hi").unwrap(),
            "mailto:help@company.ru?subject=hi"
        );
    }

    #[test]
    fn normalizes_scheme_case() {
        assert_eq!(
            validate_external_url("HTTPS://github.com").unwrap(),
            "https://github.com/"
        );
    }

    #[test]
    fn rejects_http_without_host() {
        assert!(matches!(
            validate_external_url("http://"),
            Err(AppError::Validation(_))
        ));
    }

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

//! System commands: environment info, opening external links.

use std::path::PathBuf;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_opener::OpenerExt;
use url::Url;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::audit::current_actor;
use crate::state::{AppState, ClipboardSecret};

use super::{load_connection_config, run_blocking, session_guard};

/// A receipt contains no secret and can only clear the matching copy.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardReceipt {
    ticket: String,
    clear_seconds: u32,
}

/// The native owner expires successful writes independently of the WebView.
#[tauri::command]
pub async fn write_clipboard_text(
    state: State<'_, AppState>,
    window: tauri::WebviewWindow,
    text: Zeroizing<String>,
) -> Result<ClipboardReceipt, AppError> {
    if text.is_empty() || text.len() > 64 * 1024 || text.contains('\0') {
        return Err(AppError::Validation(
            "Недопустимый текст буфера обмена".into(),
        ));
    }
    if state.clipboard_shutdown.is_closing() {
        return Err(AppError::NotAuthenticated);
    }
    let generation = state.generation();
    let gate = state.connection_gate.clone().lock_owned().await;
    let config = load_connection_config(&state).await?;
    if state.generation() != generation || (!config.test_mode && session_guard(&state).is_none()) {
        return Err(AppError::NotAuthenticated);
    }
    // Move the gate into the blocking job so cancellation of the IPC future
    // cannot allow logout/policy cleanup to race a still-running OS write.
    let seconds = config.clipboard_clear_seconds;
    let shared = state.clipboard_secret.clone();
    let shutdown = state.clipboard_shutdown.clone();
    #[cfg(windows)]
    let owner = window
        .hwnd()
        .map_err(|_| AppError::Internal("Clipboard owner unavailable".into()))?
        .0 as usize;
    #[cfg(not(windows))]
    let owner = {
        let _ = window;
        0
    };
    run_blocking(move || {
        let _gate = gate;
        let mut tracker = shared.lock().unwrap_or_else(|e| e.into_inner());
        if shutdown.is_closing() {
            return Err(AppError::NotAuthenticated);
        }
        let mut closed = true;
        let ticket = tracker
            .write(seconds, std::time::Instant::now, |ticket| {
                let (sequence, close_ok) = set_clipboard_text(text.as_str(), owner, ticket)?;
                closed = close_ok;
                Ok::<_, AppError>((text, sequence, ticket, owner))
            })?
            .ok_or(AppError::NotAuthenticated)?;
        if shutdown.is_closing() {
            // Close began during the platform call. Try to erase the successful
            // write while the UI still pumps messages; on failure the lease is
            // due immediately and the deferred close task can retry.
            let _ = tracker.clear(
                Some(ticket),
                std::time::Instant::now(),
                clear_platform_clipboard,
            );
            return Err(AppError::NotAuthenticated);
        }
        if !closed {
            // SetClipboardData succeeded, so the new lease is committed even
            // if CloseClipboard failed. Never lose track of a copied password.
            tracker.request_cleanup(ticket, std::time::Instant::now());
            return Err(AppError::Internal("Clipboard close failed".into()));
        }
        Ok(ClipboardReceipt {
            ticket: ticket.to_string(),
            clear_seconds: seconds,
        })
    })
    .await
}

#[cfg(windows)]
fn with_open_clipboard<T>(
    owner: Option<usize>,
    work: impl FnOnce() -> Result<T, AppError>,
) -> Result<(T, bool), AppError> {
    use crate::services::clipboard::CloseGuard;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::DataExchange::{CloseClipboard, OpenClipboard};
    let owner = owner.map(|raw| HWND(raw as *mut std::ffi::c_void));
    for _ in 0..10 {
        if unsafe { OpenClipboard(owner).is_ok() } {
            let guard = CloseGuard::new(|| unsafe { CloseClipboard().is_ok() });
            let result = work();
            let closed = guard.finish();
            return result.map(|value| (value, closed));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err(AppError::Internal("Clipboard unavailable".into()))
}

#[cfg(windows)]
fn set_clipboard_text(
    text: &str,
    owner: usize,
    ticket: u64,
) -> Result<(Option<u32>, bool), AppError> {
    use windows::core::w;
    use windows::Win32::System::DataExchange::{
        EmptyClipboard, GetClipboardSequenceNumber, RegisterClipboardFormatW,
    };
    // A real owner HWND is required after EmptyClipboard. Keep all three existing
    // privacy formats; text remains the last format written.
    if owner == 0 {
        return Err(AppError::Internal("Clipboard owner unavailable".into()));
    }
    let (inside_sequence, closed) = with_open_clipboard(Some(owner), || unsafe {
        EmptyClipboard().map_err(|e| AppError::Internal(format!("Clipboard clear failed: {e}")))?;
        for (name, value) in [
            (w!("CanIncludeInClipboardHistory"), 0u32),
            (w!("CanUploadToCloudClipboard"), 0u32),
            (w!("ExcludeClipboardContentFromMonitorProcessing"), 1u32),
        ] {
            let format = RegisterClipboardFormatW(name);
            if format == 0 {
                return Err(AppError::Internal(
                    "Clipboard privacy format unavailable".into(),
                ));
            }
            set_clipboard_value(format, value)?;
        }
        let marker = RegisterClipboardFormatW(w!("KMArudaLapsClipboardLease"));
        if marker == 0 {
            return Err(AppError::Internal(
                "Clipboard lease format unavailable".into(),
            ));
        }
        set_clipboard_value(marker, ticket)?;
        // This is the last operation that may fail before ownership transfers.
        // No subsequent fallible operation may discard the new lease.
        set_clipboard_text_raw(text)?;
        Ok(GetClipboardSequenceNumber())
    })?;
    // Immediate rendering is complete before closure. Capture after close as
    // well, because the platform may add its own format; this sample alone is
    // not trusted: clear also checks owner HWND, marker and exact text while
    // holding the clipboard open.
    let after_sequence = if closed {
        unsafe { GetClipboardSequenceNumber() }
    } else {
        inside_sequence
    };
    let sequence = if after_sequence == 0 {
        inside_sequence
    } else {
        after_sequence
    };
    Ok((Some(sequence), closed))
}

#[cfg(not(windows))]
fn set_clipboard_text(
    text: &str,
    _owner: usize,
    _ticket: u64,
) -> Result<(Option<u32>, bool), AppError> {
    let mut clipboard = arboard::Clipboard::new()
        .map_err(|_| AppError::Internal("Clipboard unavailable".into()))?;
    clipboard
        .set_text(text.to_owned())
        .map_err(|_| AppError::Internal("Clipboard write failed".into()))?;
    Ok((None, true))
}

/// Writes a fixed-size clipboard format (privacy DWORD or internal lease ticket).
#[cfg(windows)]
unsafe fn set_clipboard_value<T: Copy>(format: u32, value: T) -> Result<(), AppError> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::SetClipboardData;
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    let hglobal = GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of::<T>())
        .map_err(|e| AppError::Internal(format!("буфер обмена: {e}")))?;
    let ptr = GlobalLock(hglobal);
    if ptr.is_null() {
        let _ = GlobalFree(Some(hglobal));
        return Err(AppError::Internal("буфер обмена: нет памяти".into()));
    }
    std::ptr::write_unaligned(ptr.cast::<T>(), value);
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
        // Ownership was not transferred on failure. Wipe the allocated UTF-16
        // text where possible before releasing it.
        let ptr = GlobalLock(hglobal);
        if !ptr.is_null() {
            std::ptr::write_bytes(ptr.cast::<u8>(), 0, bytes);
            let _ = GlobalUnlock(hglobal);
        }
        let _ = GlobalFree(Some(hglobal));
        return Err(AppError::Internal(format!("буфер обмена: {e}")));
    }
    Ok(())
}

/// Windows performs the sequence/text comparison and emptying inside the same
/// exclusive clipboard-open scope. Do not clear if another application has
/// replaced even the same text. The 32-bit OS sequence number can wrap (or
/// return zero); require the private lease format and exact text as well.
/// This is ownership evidence, not protection against an adversarial process
/// that can deliberately reproduce our clipboard data.
#[cfg(windows)]
fn clear_platform_clipboard(secret: &ClipboardSecret) -> Result<bool, AppError> {
    use windows::core::w;
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{
        EmptyClipboard, GetClipboardData, GetClipboardOwner, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, RegisterClipboardFormatW,
    };
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    let expected = Zeroizing::new(
        secret
            .0
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>(),
    );
    with_open_clipboard(None, || unsafe {
        let sequence = GetClipboardSequenceNumber();
        if Some(sequence) != secret.1 {
            if sequence == 0 {
                return Err(AppError::Internal("Clipboard sequence unavailable".into()));
            }
            return Ok(false);
        }
        // The post-close sequence read may have raced an outside writer. The
        // clipboard must still belong to our main window, not merely have the
        // same text or a copied private format.
        let owner = GetClipboardOwner()
            .map_err(|_| AppError::Internal("Clipboard owner unavailable".into()))?;
        if owner.0 as usize != secret.3 {
            return Ok(false);
        }
        let marker = RegisterClipboardFormatW(w!("KMArudaLapsClipboardLease"));
        if marker == 0 {
            return Err(AppError::Internal(
                "Clipboard lease format unavailable".into(),
            ));
        }
        if IsClipboardFormatAvailable(marker).is_err() {
            return Ok(false);
        }
        let marker_handle = GetClipboardData(marker)
            .map_err(|_| AppError::Internal("Clipboard read failed".into()))?;
        let marker_memory = HGLOBAL(marker_handle.0);
        let marker_size = GlobalSize(marker_memory);
        if marker_size == 0 {
            return Err(AppError::Internal("Clipboard read failed".into()));
        }
        if marker_size < std::mem::size_of::<u64>() {
            return Ok(false);
        }
        let marker_ptr = GlobalLock(marker_memory).cast::<u64>();
        if marker_ptr.is_null() {
            return Err(AppError::Internal("Clipboard read failed".into()));
        }
        let marker_matches = marker_ptr.read_unaligned() == secret.2;
        let _ = GlobalUnlock(marker_memory);
        if !marker_matches {
            return Ok(false);
        }
        let format = u32::from(CF_UNICODETEXT.0);
        if IsClipboardFormatAvailable(format).is_err() {
            return Ok(false);
        }
        let handle = GetClipboardData(format)
            .map_err(|_| AppError::Internal("Clipboard read failed".into()))?;
        let memory = HGLOBAL(handle.0);
        let bytes = expected.len() * std::mem::size_of::<u16>();
        let current_size = GlobalSize(memory);
        if current_size == 0 {
            return Err(AppError::Internal("Clipboard read failed".into()));
        }
        if current_size < bytes {
            return Ok(false);
        }
        let ptr = GlobalLock(memory).cast::<u16>();
        if ptr.is_null() {
            return Err(AppError::Internal("Clipboard read failed".into()));
        }
        // Only inspect the expected length; never allocate or return arbitrary
        // text from another process. The expected terminator enforces equality.
        let matches = std::slice::from_raw_parts(ptr, expected.len()) == expected.as_slice();
        let _ = GlobalUnlock(memory);
        if !matches {
            return Ok(false);
        }
        let current_sequence = GetClipboardSequenceNumber();
        if current_sequence != sequence {
            if current_sequence == 0 {
                return Err(AppError::Internal("Clipboard sequence unavailable".into()));
            }
            return Ok(false);
        }
        EmptyClipboard().map_err(|_| AppError::Internal("Clipboard clear failed".into()))?;
        Ok(true)
    })
    .map(|(cleared, _closed)| cleared)
    // If EmptyClipboard succeeded, the data itself is gone even if closing
    // required another attempt. The guard has already made those attempts.
}

/// Other desktop platforms lack the Windows atomic compare-and-empty API:
/// compare before clearing as best effort, without claiming external atomicity.
#[cfg(not(windows))]
fn clear_platform_clipboard(secret: &ClipboardSecret) -> Result<bool, AppError> {
    let mut clipboard = arboard::Clipboard::new()
        .map_err(|_| AppError::Internal("Clipboard unavailable".into()))?;
    match clipboard.get_text() {
        Ok(current) => {
            let current = Zeroizing::new(current);
            if current.as_str() != secret.0.as_str() {
                return Ok(false);
            }
            clipboard
                .set_text(String::new())
                .map_err(|_| AppError::Internal("Clipboard clear failed".into()))?;
            Ok(true)
        }
        Err(arboard::Error::ContentNotAvailable) => Ok(false),
        Err(_) => Err(AppError::Internal("Clipboard read failed".into())),
    }
}

/// Clear only a successful copy identified by the opaque receipt, never
/// arbitrary caller-supplied clipboard text or a newer copy with equal text.
#[tauri::command]
pub async fn clear_clipboard_if_current(
    state: State<'_, AppState>,
    ticket: String,
) -> Result<bool, AppError> {
    let ticket = ticket
        .parse::<u64>()
        .map_err(|_| AppError::Validation("Invalid clipboard receipt".into()))?;
    let shared = state.clipboard_secret.clone();
    run_blocking(move || {
        shared.lock().unwrap_or_else(|e| e.into_inner()).clear(
            Some(ticket),
            std::time::Instant::now(),
            clear_platform_clipboard,
        )
    })
    .await
}

/// Logout / policy cleanup retains the lease on error for the expiry worker.
pub fn clear_clipboard_if_secret(state: &AppState) {
    let mut tracker = state
        .clipboard_secret
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _ = tracker.clear(None, std::time::Instant::now(), clear_platform_clipboard);
}

/// Prevent pending writes after window close and attempt a final clear.
pub fn close_clipboard(state: &AppState) {
    let mut tracker = state
        .clipboard_secret
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    tracker.close();
    let _ = tracker.clear(None, std::time::Instant::now(), clear_platform_clipboard);
}

/// One process-owned timer, independent of tabs, copy audit latency and
/// WebView unmount. The worker rechecks the deadline under the same mutex as
/// writes and clears, so no old timer can erase a new lease.
pub fn spawn_clipboard_expiry(state: AppState, app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let shared = state.clipboard_secret.clone();
            let now = std::time::Instant::now();
            let due = match shared.try_lock() {
                Ok(tracker) => tracker.due(now),
                Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner().due(now),
                Err(std::sync::TryLockError::WouldBlock) => false,
            };
            if !due {
                continue;
            }
            let result = run_blocking(move || {
                let mut tracker = shared.lock().unwrap_or_else(|e| e.into_inner());
                let now = std::time::Instant::now();
                if !tracker.due(now) {
                    return Ok((false, false));
                }
                match tracker.clear(None, now, clear_platform_clipboard) {
                    Ok(cleared) => Ok((cleared, false)),
                    Err(_) => Ok((false, tracker.take_failure_notice())),
                }
            })
            .await;
            if let Ok((cleared, failed)) = result {
                if cleared {
                    let _ = app.emit("clipboard-expired", ());
                }
                if failed {
                    let _ = app.emit("clipboard-expiry-failed", ());
                }
            }
        }
    });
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

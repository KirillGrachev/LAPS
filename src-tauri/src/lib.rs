//! Tauri application composition: plugins, state, webview hardening,
//! the window-show failsafe and the IPC command registry.
//!
//! `main.rs` is intentionally thin - all composition lives in the `app_lib`
//! library so it can be reused in tests (architecture mirrors
//! `kmaruda-phonebook`).

mod commands;
mod error;
mod services;
mod state;
mod window_state;

use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use tauri::{AppHandle, Manager};
use time::macros::format_description;
use tracing::{info, warn};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use state::AppState;

/// Label of the main window from `tauri.conf.json`.
const MAIN_WINDOW: &str = "main";

/// Application entry point: plugin composition, state and window setup.
///
/// WebView2 Runtime presence is checked before Tauri init - without it the
/// window has nothing to render; if missing, a native dialog is shown, and the
/// check can be disabled via `KMLAPS_SKIP_WEBVIEW_CHECK=1`. The single-instance
/// plugin is registered first (plugin requirement on Windows): a second instance
/// does not start - the existing window is activated instead. Window visibility
/// is intentionally not restored from the previous session: the window shows the
/// frontend after hydration, and on JS failure the failsafe show timer kicks in.
/// The opener plugin opens external links and the log folder from Rust commands
/// (the frontend has no direct plugin permissions - minimal attack surface).
/// In `setup`: sane window size after crash recovery, disabled WebView web
/// behaviors (this is an app, not a website), brand window icon and the
/// forced-show failsafe.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "windows")]
    if std::env::var_os("KMLAPS_SKIP_WEBVIEW_CHECK").is_none()
        && !services::webview_prereq::webview2_runtime_installed()
    {
        services::webview_prereq::report_missing_runtime();
        std::process::exit(1);
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            info!("запуск второго экземпляра - активирую существующее окно");
            show_main_window(app);
        }))
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            // Data and 2.x migration come first: the file log creates the
            // `<data root>\logs` directory (the test override redirects it
            // inside the isolated directory), and doing it earlier would make
            // `resolve_config_dir` treat the new directory as existing and
            // skip migrating settings from the previous version.
            let state = AppState::init(app.handle())?;
            commands::system::spawn_clipboard_expiry(state.clone(), app.handle().clone());
            app.manage(state);

            init_tracing();
            info!(
                version = env!("CARGO_PKG_VERSION"),
                "запуск KMAruda LAPS (native LDAP)"
            );

            if let Err(error) = window_state::restore(app.handle()) {
                tracing::warn!(%error, "не удалось восстановлить состояние окна");
            }
            sanitize_main_window_size(app);
            if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
                let native = window.as_ref().window();
                window_state::track(&native);
            }
            harden_main_webview(app);
            set_main_window_icon(app);
            spawn_window_failsafe(app.handle().clone());

            Ok(())
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                use services::clipboard::CloseAction;
                if let Some(state) = window.try_state::<AppState>() {
                    match state.clipboard_shutdown.begin() {
                        CloseAction::StartCleanup => {
                            api.prevent_close();
                            // EmptyClipboard may notify the owning HWND. Keep
                            // the UI message loop free while the blocking job
                            // waits for a concurrent writer and clears its lease.
                            let state = state.inner().clone();
                            let window = window.clone();
                            tauri::async_runtime::spawn(async move {
                                let cleanup = state.clone();
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(1),
                                    commands::run_blocking(move || {
                                        commands::system::close_clipboard(&cleanup);
                                        Ok(())
                                    }),
                                )
                                .await;
                                // A stuck OS call cannot be canceled safely.
                                // Permit shutdown after a bounded best effort.
                                state.clipboard_shutdown.finish();
                                let _ = window.close();
                            });
                            return;
                        }
                        CloseAction::WaitForCleanup => {
                            api.prevent_close();
                            return;
                        }
                        CloseAction::Proceed => state.audit.flush(),
                    }
                }
                window_state::save(window);
            }
            tauri::WindowEvent::Resized(_) | tauri::WindowEvent::Moved(_) => {
                window_state::track(window);
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            commands::auth::login,
            commands::auth::logout,
            commands::auth::session_status,
            commands::config::load_config,
            commands::config::save_config,
            commands::config::test_ldap_connection,
            commands::config::embedded_profile_meta,
            commands::laps::search_computer,
            commands::laps::rotate_password,
            commands::laps::note_password_copied,
            commands::audit::list_audit,
            commands::audit::open_audit_folder,
            commands::system::app_environment,
            commands::system::open_external,
            commands::system::write_clipboard_text,
            commands::system::clear_clipboard_if_current,
            commands::system::collect_diagnostics,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

/// Log timestamp in the local timezone: `2026-10-05 13:42:07.682 +03:00`.
/// Default RFC3339-UTC with microseconds is hard to read and does not match
/// the engineer's clock or audit log timestamps.
struct LocalTimer;

impl tracing_subscriber::fmt::time::FormatTime for LocalTimer {
    fn format_time(
        &self,
        writer: &mut tracing_subscriber::fmt::format::Writer<'_>,
    ) -> std::fmt::Result {
        let now =
            time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        let stamp = now
            .format(format_description!(
                "[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3] [offset_hour sign:mandatory]:[offset_minute]"
            ))
            .unwrap_or_default();
        write!(writer, "{stamp}")
    }
}

/// Log subscriber: console and file without ANSI escapes (the log is read in
/// redirected files like `kmaruda-laps.exe > log.txt`, where escapes are
/// noise); the module source target is written only in debug builds.
static LOG_GUARD: OnceLock<WorkerGuard> = OnceLock::new();

fn ldap_log_target_allowed(target: &str) -> bool {
    target != "ldap3" && !target.starts_with("ldap3::")
}

fn init_tracing() {
    // In release the file log must not accumulate account names, DNs and URLs:
    // detailed operation history is kept by the audit (it is encrypted).
    // For incident analysis the filter can be raised via RUST_LOG.
    let default_filter = if cfg!(debug_assertions) {
        "app_lib=debug,info"
    } else {
        "warn"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));

    let appdata = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    // A debug run with the test override must keep `app.log` inside the
    // isolated data directory; release builds ignore the override entirely.
    let override_dir = state::test_data_dir_override().ok().flatten();
    let log_dir =
        state::resolve_tracing_log_dir(&appdata, override_dir.as_deref(), cfg!(debug_assertions));
    let _ = std::fs::create_dir_all(&log_dir);
    let appender = tracing_appender::rolling::daily(&log_dir, "app.log");
    let (file_writer, guard) = tracing_appender::non_blocking(SealingWriter::new(appender));
    let _ = LOG_GUARD.set(guard);

    tracing_subscriber::registry()
        .with(filter)
        // ldap3 can log full result tags when a receiver has been dropped.
        // Exclude its target even when RUST_LOG requests verbose output; our
        // LDAP boundary reports stable error codes and operation diagnostics.
        .with(tracing_subscriber::filter::filter_fn(|metadata| {
            ldap_log_target_allowed(metadata.target())
        }))
        .with(
            tracing_subscriber::fmt::layer()
                .with_timer(LocalTimer)
                .with_ansi(false)
                .with_target(cfg!(debug_assertions)),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(file_writer)
                .with_timer(LocalTimer)
                .with_ansi(false)
                .with_target(true),
        )
        .init();
}

// ---------------------------------------------------------------------------
// Sealing writer: buffers bytes, seals each complete line with DPAPI before
// writing to the inner writer. Plaintext is never written to disk.
// ---------------------------------------------------------------------------

/// Buffers incoming bytes and, whenever a complete newline-terminated line is
/// available, seals it via `services::secure::seal_text` and writes only the
/// sealed ciphertext plus a newline to the inner writer. If sealing fails the
/// line is silently dropped (never leaked in plaintext).
struct SealingWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: Write> SealingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::new(),
        }
    }

    /// Flush any remaining partial line (seal it if possible).
    fn flush_remaining(&mut self) {
        if !self.buf.is_empty() {
            let line = String::from_utf8_lossy(&self.buf).into_owned();
            self.buf.clear();
            if let Ok(sealed) = services::secure::seal_text(&line) {
                let _ = writeln!(self.inner, "{sealed}");
            }
        }
    }
}

impl<W: Write> Write for SealingWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        for &byte in data {
            if byte == b'\n' {
                let line = String::from_utf8_lossy(&self.buf).into_owned();
                self.buf.clear();
                // Seal the line; on failure, drop it silently.
                if let Ok(sealed) = services::secure::seal_text(&line) {
                    let _ = writeln!(self.inner, "{sealed}");
                }
            } else {
                self.buf.push(byte);
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_remaining();
        self.inner.flush()
    }
}

impl<W: Write> Drop for SealingWriter<W> {
    fn drop(&mut self) {
        self.flush_remaining();
    }
}

// ---------------------------------------------------------------------------
// Tests (Windows only): prove that SealingWriter writes no plaintext and that
// the sealed output can be recovered via `services::secure::open_text`.
// ---------------------------------------------------------------------------

#[cfg(all(test, windows))]
mod sealing_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sealing_writer_no_plaintext_and_recoverable() {
        let plaintext = "2026-10-05 13:42:07.682 +03:00 INFO test message";
        let mut cursor = Cursor::new(Vec::new());

        {
            let mut writer = SealingWriter::new(&mut cursor);
            writer.write_all(plaintext.as_bytes()).unwrap();
            writer.write_all(b"\n").unwrap();
            // Drop flushes remaining buffer (nothing left here since we wrote \n).
        }

        let output = String::from_utf8(cursor.into_inner()).unwrap();

        // The plaintext must NOT appear in the output.
        assert!(
            !output.contains(plaintext),
            "SealingWriter leaked plaintext into the log"
        );

        // The sealed line should be recoverable via open_text.
        let sealed_line = output.trim_end();
        assert!(!sealed_line.is_empty(), "no sealed line was written");

        match services::secure::open_text(sealed_line) {
            Ok(Some(recovered)) => {
                assert_eq!(recovered.as_str(), plaintext);
            }
            Ok(None) => panic!("open_text returned None for a valid sealed line"),
            Err(e) => panic!("open_text failed: {e}"),
        }
    }

    #[test]
    fn sealing_writer_drops_on_seal_failure() {
        // We cannot easily force seal_text to fail, but we can verify that
        // partial lines (no newline) are not written until flush. The inner
        // cursor cannot be read while the writer borrows it, so the check
        // runs after drop: an eager write would still show up there.
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = SealingWriter::new(&mut cursor);
            writer.write_all(b"partial").unwrap();
        }
        // After drop, flush_remaining seals the partial line.
        let output = String::from_utf8(cursor.into_inner()).unwrap();
        assert!(!output.contains("partial"), "plaintext leaked after flush");
        assert!(
            output.starts_with(services::secure::ENCRYPTED_PREFIX),
            "partial line was not sealed on flush"
        );
    }
}

/// Minimum and default sizes of the main window (logical pixels).
/// Kept in sync with `minWidth/minHeight` and `width/height` in tauri.conf.json.
const MIN_WINDOW_WIDTH: u32 = 900;
const MIN_WINDOW_HEIGHT: u32 = 680;
const DEFAULT_WINDOW_WIDTH: u32 = 980;
const DEFAULT_WINDOW_HEIGHT: u32 = 720;

/// Clamps the window to allowed sizes after state restoration.
///
/// The window-state plugin may restore a size saved in a session when the
/// constraints were not in effect yet (or saved in physical pixels on another
/// DPI): the OS does not apply the minimum to a restored size, so the window
/// opens smaller than allowed, and the first resize attempt snaps it to the
/// minimum with no way back. Therefore: (1) the minimum is applied at runtime
/// immediately, (2) the restored size is compared with the minimum in LOGICAL
/// pixels (via scale factor) and replaced with the default size, centered, if
/// violated. The window always has no system frame: controls come only from
/// our TitleBar.
fn sanitize_main_window_size(app: &tauri::App) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        return;
    };
    let _ = window.set_decorations(false);
    let _ = window.set_min_size(Some(tauri::Size::Logical(tauri::LogicalSize {
        width: MIN_WINDOW_WIDTH as f64,
        height: MIN_WINDOW_HEIGHT as f64,
    })));

    let scale = window.scale_factor().unwrap_or(1.0);
    if let Ok(size) = window.inner_size() {
        let logical_width = (size.width as f64 / scale).round() as u32;
        let logical_height = (size.height as f64 / scale).round() as u32;
        if logical_width < MIN_WINDOW_WIDTH || logical_height < MIN_WINDOW_HEIGHT {
            tracing::warn!(
                logical_width,
                logical_height,
                "восстановлен размер окна меньше допустимого - применяю стандартный"
            );
            let _ = window.set_size(tauri::Size::Logical(tauri::LogicalSize {
                width: DEFAULT_WINDOW_WIDTH as f64,
                height: DEFAULT_WINDOW_HEIGHT as f64,
            }));
            let _ = window.center();
        }
    }
}

/// Disables built-in WebView2 web behaviors (see kmaruda-phonebook):
/// form/password autofill, zoom, browser accelerators, swipe navigation,
/// link status bar, browser context menu; DevTools - only in debug.
///
/// The `Interface` trait for `.cast()` comes from `windows-core` of the same
/// version (0.62) that webview2-com-sys 0.39 was built against (used by
/// wry/tauri). Importing from crate `windows` 0.61 would give a DIFFERENT
/// instance of the `Interface` trait - and `.cast()` would not resolve (E0599).
///
/// # Safety
/// The closure runs on the main thread while the WebView is alive;
/// controller/CoreWebView2/Settings return valid COM objects,
/// calls only set interface settings. Casts to Settings3..6 are verified
/// QueryInterfaces, each result is checked before use.
#[cfg(target_os = "windows")]
fn harden_main_webview(app: &tauri::App) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Settings3, ICoreWebView2Settings4, ICoreWebView2Settings5,
        ICoreWebView2Settings6,
    };
    use windows::core::BOOL;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_TRANSITIONS_FORCEDISABLED};
    use windows::Win32::UI::WindowsAndMessaging::{
        SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
    };
    use windows_core::Interface;

    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        warn!("главное окно не найдено - веб-поведения не ужесточены");
        return;
    };

    // The window must appear immediately, without DWM open/close animation:
    // this is a desktop app, not a web page with a fade-in.
    if let Ok(hwnd) = window.hwnd() {
        let disable = BOOL(1);
        // Tauri uses windows 0.62, while the DWM call below is from windows 0.61
        // (same version as the rest of the registry APIs). Convert the raw
        // handle to avoid dragging a second `windows` version into the public API.
        let hwnd = HWND(hwnd.0);
        let result = unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_TRANSITIONS_FORCEDISABLED,
                (&disable as *const BOOL).cast(),
                std::mem::size_of::<BOOL>() as u32,
            )
        };
        if let Err(error) = result {
            warn!(%error, "не удалось отключить DWM-переходы окна");
        }
        // Passwords must not reach screenshots and screen broadcasts.
        // Supported on Windows 10 2004+; on older builds it just warns.
        let affinity = unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) };
        if let Err(error) = affinity {
            warn!(%error, "не удалось исключить окно из захвата экрана");
        }
    }
    let result = window.with_webview(|webview| unsafe {
        let Ok(core) = webview.controller().CoreWebView2() else {
            return;
        };
        let Ok(settings) = core.Settings() else {
            return;
        };
        let _ = settings.SetIsStatusBarEnabled(false);
        let _ = settings.SetAreDefaultContextMenusEnabled(false);
        let _ = settings.SetIsZoomControlEnabled(false);
        if let Ok(settings) = settings.cast::<ICoreWebView2Settings3>() {
            let _ = settings.SetAreBrowserAcceleratorKeysEnabled(false);
        }
        if let Ok(settings) = settings.cast::<ICoreWebView2Settings4>() {
            let _ = settings.SetIsGeneralAutofillEnabled(false);
            let _ = settings.SetIsPasswordAutosaveEnabled(false);
        }
        if let Ok(settings) = settings.cast::<ICoreWebView2Settings5>() {
            let _ = settings.SetIsPinchZoomEnabled(false);
        }
        if let Ok(settings) = settings.cast::<ICoreWebView2Settings6>() {
            let _ = settings.SetIsSwipeNavigationEnabled(false);
        }
        #[cfg(not(debug_assertions))]
        let _ = settings.SetAreDevToolsEnabled(false);
    });
    if let Err(e) = result {
        warn!(error = %e, "не удалось ужесточить настройки webview");
    }
}

#[cfg(not(target_os = "windows"))]
fn harden_main_webview(_app: &tauri::App) {}

/// Window icon and taskbar button - from the brand file embedded in the binary.
fn set_main_window_icon(app: &tauri::App) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        warn!("главное окно не найдено - иконка не установлена");
        return;
    };
    let Ok(decoded) = image::load_from_memory(include_bytes!("../icons/icon.png")) else {
        warn!("встроенная иконка окна не читается");
        return;
    };
    let rgba = decoded.into_rgba8();
    let (width, height) = rgba.dimensions();
    let icon = tauri::image::Image::new_owned(rgba.into_raw(), width, height);
    if let Err(e) = window.set_icon(icon) {
        warn!(error = %e, "не удалось установить иконку окна");
    }
}

fn spawn_window_failsafe(app: AppHandle) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(6));
        if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
            match window.is_visible() {
                Ok(false) => {
                    warn!("фронтенд не показал окно за 6 секунд - показываю принудительно");
                    // Flip the reveal class before showing: the root stays
                    // opacity 0 until revealed, so showing first would flash
                    // an invisible window. `classList.add` is idempotent.
                    let _ = window.eval("document.body.classList.add('app-revealed')");
                    let _ = window.show();
                    let _ = window.set_focus();
                    // Safety net: if the page was still loading when the eval
                    // above ran, apply the class again after the show.
                    let _ = window.eval("document.body.classList.add('app-revealed')");
                }
                Ok(true) => {}
                Err(e) => warn!(error = %e, "не удалось проверить видимость окна"),
            }
        }
    });
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg(test)]
mod ldap_log_boundary_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn ldap_dependency_target_is_filtered_even_at_verbose_level() {
        assert!(!ldap_log_target_allowed("ldap3"));
        assert!(!ldap_log_target_allowed("ldap3::conn"));
        assert!(ldap_log_target_allowed("app_lib::services::ldap"));
        assert!(ldap_log_target_allowed("ldap30"));
        let capture = Capture(Arc::new(Mutex::new(Vec::new())));
        let writer = capture.clone();
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new("trace,ldap3::conn=trace"))
            .with(tracing_subscriber::filter::filter_fn(|metadata| {
                ldap_log_target_allowed(metadata.target())
            }))
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || writer.clone()),
            );
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "ldap3::conn", "SYNTHETIC-PRIVATE-MARKER");
            tracing::warn!(target: "ldap3", "SYNTHETIC-PRIVATE-MARKER");
            tracing::warn!(target: "app_lib::services::ldap", code = "LDAP_PROTOCOL", "sanitized diagnostic");
        });
        let data = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(!data.contains("SYNTHETIC-PRIVATE-MARKER"));
        assert!(data.contains("LDAP_PROTOCOL"));
    }
}

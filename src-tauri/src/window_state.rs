//! Small persistence of the main window size/position.
//!
//! This used to be done by `tauri-plugin-window-state`, but it wrote to
//! `app_config_dir()` derived from `identifier` (`%APPDATA%\com.kmaruda.laps`)
//! and returned the old folder. Here the state lives next to `config.json`
//! in `%APPDATA%\KMAruda LAPS`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, PhysicalPosition, PhysicalSize, WebviewWindow, Window};

use crate::services::crypto;
use crate::state::AppState;

const STATE_FILE: &str = "window.json";
const CORRUPT_SUFFIX: &str = ".corrupt";
const SEAL_CONTEXT: &[u8] = b"kmaruda-laps/window/v1";
const FALLBACK_WIDTH: u32 = 980;
const FALLBACK_HEIGHT: u32 = 720;
const MIN_WIDTH: u32 = 900;
const MIN_HEIGHT: u32 = 680;
const MAXIMIZE_MARGIN_X: u32 = 32;
const MAXIMIZE_MARGIN_Y: u32 = 80;

/// Path of the window state file next to `config.json`.
fn window_state_path(config_dir: &std::path::Path) -> PathBuf {
    config_dir.join(STATE_FILE)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct SavedWindowState {
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    maximized: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct NormalBounds {
    width: u32,
    height: u32,
    x: i32,
    y: i32,
}

/// Monitor rectangle decoupled from Tauri so the helpers stay pure and testable.
#[derive(Debug, Clone, Copy)]
struct MonitorRect {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

fn remember(app: &AppHandle, bounds: NormalBounds) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    if let Ok(mut slot) = state.last_normal_bounds.write() {
        *slot = Some(bounds);
    };
}

fn last_normal(app: &AppHandle) -> Option<NormalBounds> {
    let state = app.try_state::<AppState>()?;
    state.last_normal_bounds.read().ok().and_then(|slot| *slot)
}

/// Whether the saved bounds look like a maximized window (pure, no Tauri).
fn saved_bounds_look_maximized(saved: &SavedWindowState, monitors: &[MonitorRect]) -> bool {
    saved.maximized
        && monitors.iter().any(|monitor| {
            saved.width >= monitor.width.saturating_sub(MAXIMIZE_MARGIN_X)
                && saved.height >= monitor.height.saturating_sub(MAXIMIZE_MARGIN_Y)
        })
}

/// Whether the saved bounds are visible on some monitor (pure, no Tauri).
fn saved_bounds_visible(saved: &SavedWindowState, monitors: &[MonitorRect]) -> bool {
    monitors.iter().any(|monitor| {
        let left = monitor.x as i64;
        let top = monitor.y as i64;
        let right = left + monitor.width as i64;
        let bottom = top + monitor.height as i64;
        (saved.x as i64) < right
            && (saved.x as i64 + saved.width as i64) > left
            && (saved.y as i64) < bottom
            && (saved.y as i64 + saved.height as i64) > top
    })
}

/// Collects monitor rectangles from Tauri into pure `MonitorRect`s so
/// `resolve_restore_plan` operates only on ready data.
fn collect_monitor_rects(window: &WebviewWindow) -> Vec<MonitorRect> {
    window
        .available_monitors()
        .unwrap_or_default()
        .iter()
        .map(|monitor| {
            let size = monitor.size();
            let position = monitor.position();
            MonitorRect {
                x: position.x,
                y: position.y,
                width: size.width,
                height: size.height,
            }
        })
        .collect()
}

/// Restore plan: what to apply to the window and which bounds to remember.
/// Pure enum without Tauri - `resolve_restore_plan` computes it,
/// and `restore` only applies it.
#[derive(Debug, Clone, Copy)]
enum RestorePlan {
    /// Previously maximized window: default size + centering,
    /// final bounds are taken from the window's `outer_position`.
    FallbackWithCenter { width: u32, height: u32 },
    /// Saved bounds are visible on the monitors: saved size +
    /// saved position, final bounds are the saved ones themselves.
    SavedWithSavedPosition {
        width: u32,
        height: u32,
        x: i32,
        y: i32,
    },
    /// Saved bounds are off the monitors (monitor disconnected): saved
    /// size + centering, final bounds from `outer_position`.
    SavedWithCenter { width: u32, height: u32 },
}

/// Pure computation of the restore plan from the saved bounds and
/// monitor rectangles. Returns `None` when the saved bounds are below
/// the allowed minimum - then the window is not restored.
fn resolve_restore_plan(saved: &SavedWindowState, monitors: &[MonitorRect]) -> Option<RestorePlan> {
    if saved.width < MIN_WIDTH || saved.height < MIN_HEIGHT {
        return None;
    }
    // Older versions could save the size of an already maximized window.
    // If the "normal" size matches the screen, take the default; otherwise
    // restore would produce a huge window without the maximized state.
    let looks_like_maximized = saved_bounds_look_maximized(saved, monitors);
    if looks_like_maximized {
        return Some(RestorePlan::FallbackWithCenter {
            width: FALLBACK_WIDTH,
            height: FALLBACK_HEIGHT,
        });
    }
    // Monitors may have been disconnected: do not open the window outside
    // all screens. With an empty monitor array `saved_bounds_visible` is
    // always `false`, so the `visible` check here is redundant. An off-screen
    // `(x, y)` with no monitors means centering, not the saved position
    // beyond the screens.
    if !monitors.is_empty() && saved_bounds_visible(saved, monitors) {
        return Some(RestorePlan::SavedWithSavedPosition {
            width: saved.width,
            height: saved.height,
            x: saved.x,
            y: saved.y,
        });
    }
    Some(RestorePlan::SavedWithCenter {
        width: saved.width,
        height: saved.height,
    })
}

/// Writes bytes atomically: temp file in the same directory, sync, then rename.
fn atomic_write(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("cannot determine parent directory")?;
    fs::create_dir_all(dir)
        .map_err(|e| format!("не удалось создать директорию {}: {}", dir.display(), e))?;

    let tmp_path = dir.join(format!("{}.tmp", STATE_FILE));
    let mut file = fs::File::create(&tmp_path)
        .map_err(|e| format!("не удалось создать временный файл: {}", e))?;
    file.write_all(data)
        .map_err(|e| format!("не удалось записать временный файл: {}", e))?;
    file.sync_all()
        .map_err(|e| format!("не удалось синхронизировать временный файл: {}", e))?;
    drop(file);

    fs::rename(&tmp_path, path)
        .map_err(|e| format!("не удалось переименовать временный файл: {}", e))?;

    Ok(())
}

/// Quarantines a corrupt file by renaming it with `.corrupt` suffix.
fn quarantine_corrupt(path: &std::path::Path) {
    let corrupt_path = {
        let mut p = path.as_os_str().to_os_string();
        p.push(CORRUPT_SUFFIX);
        PathBuf::from(p)
    };
    if let Err(e) = fs::rename(path, &corrupt_path) {
        tracing::warn!(path = %path.display(), %e, "не удалось поместить повреждённый файл в карантин");
    } else {
        tracing::info!(path = %path.display(), corrupt = %corrupt_path.display(), "повреждённый файл window.json помещён в карантин");
    }
}

/// Reads and parses `window.json`. Handles encrypted (KMLAPS1), legacy plaintext,
/// and corrupt files. Transparently migrates legacy plaintext to encrypted form.
fn load_saved_state(path: &std::path::Path) -> Result<SavedWindowState, String> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(error) => {
            return Err(format!(
                "не удалось прочитать {}: {}",
                path.display(),
                error
            ));
        }
    };

    // Check for KMLAPS1 encrypted container (8-byte magic prefix).
    if raw.starts_with(b"KMLAPS1") {
        let config_dir = path.parent().ok_or("cannot determine config directory")?;
        let master = crypto::load_or_create_master_key(config_dir)
            .map_err(|e| format!("не удалось загрузить ключ шифрования: {}", e))?;
        match crypto::open_bytes(&raw, SEAL_CONTEXT, &master) {
            Ok(plain) => match serde_json::from_slice::<SavedWindowState>(&plain) {
                Ok(saved) => Ok(saved),
                Err(error) => {
                    quarantine_corrupt(path);
                    Err(format!(
                        "не удалось распарсить расшифрованные данные {}: {}",
                        path.display(),
                        error
                    ))
                }
            },
            Err(_) => {
                quarantine_corrupt(path);
                Err(format!(
                    "не удалось расшифровать {}: файл повреждён или ключ недоступен",
                    path.display()
                ))
            }
        }
    } else {
        // Legacy plaintext: try to parse, then migrate to encrypted form.
        match serde_json::from_slice::<SavedWindowState>(&raw) {
            Ok(saved) => {
                // Transparently re-encrypt the legacy file.
                let config_dir = path.parent().unwrap_or(std::path::Path::new("."));
                if let Ok(master) = crypto::load_or_create_master_key(config_dir) {
                    if let Ok(sealed) = crypto::seal_bytes(&raw, SEAL_CONTEXT, &master) {
                        if let Err(e) = atomic_write(path, &sealed) {
                            tracing::warn!(path = %path.display(), %e, "не удалось мигрировать window.json на шифрование");
                        } else {
                            tracing::info!(path = %path.display(), "window.json мигрирован на шифрование");
                        }
                    }
                }
                Ok(saved)
            }
            Err(error) => {
                quarantine_corrupt(path);
                Err(format!(
                    "не удалось распарсить {}: {}",
                    path.display(),
                    error
                ))
            }
        }
    }
}

/// Applies the restore plan to the window: sets size/position,
/// centers when needed, reads the final `outer_position`.
/// Exact Tauri calls are logged via `tracing::warn!`.
fn apply_restore_plan(window: &WebviewWindow, plan: RestorePlan) -> NormalBounds {
    match plan {
        RestorePlan::FallbackWithCenter { width, height } => {
            if let Err(error) = window.set_size(tauri::Size::Logical(tauri::LogicalSize {
                width: width as f64,
                height: height as f64,
            })) {
                tracing::warn!(%error, "не удалось выставить дефолт размера при восстановлении");
            }
            if let Err(error) = window.center() {
                tracing::warn!(%error, "не удалось центрировать окно при восстановлении");
            }
            let (x, y) = match window.outer_position() {
                Ok(p) => (p.x, p.y),
                Err(error) => {
                    tracing::warn!(%error, "не удалось прочитать outer_position при восстановлении");
                    (0, 0)
                }
            };
            NormalBounds {
                width,
                height,
                x,
                y,
            }
        }
        RestorePlan::SavedWithSavedPosition {
            width,
            height,
            x,
            y,
        } => {
            if let Err(error) =
                window.set_size(tauri::Size::Physical(PhysicalSize::new(width, height)))
            {
                tracing::warn!(%error, "не удалось выставить сохранённый размер при восстановлении");
            }
            if let Err(error) =
                window.set_position(tauri::Position::Physical(PhysicalPosition::new(x, y)))
            {
                tracing::warn!(%error, "не удалось выставить сохранённую позицию при восстановлении");
            }
            NormalBounds {
                width,
                height,
                x,
                y,
            }
        }
        RestorePlan::SavedWithCenter { width, height } => {
            if let Err(error) =
                window.set_size(tauri::Size::Physical(PhysicalSize::new(width, height)))
            {
                tracing::warn!(%error, "не удалось выставить сохранённый размер при восстановлении");
            }
            if let Err(error) = window.center() {
                tracing::warn!(%error, "не удалось центрировать окно при восстановлении");
            }
            let (x, y) = match window.outer_position() {
                Ok(p) => (p.x, p.y),
                Err(error) => {
                    tracing::warn!(%error, "не удалось прочитать outer_position при восстановлении");
                    (0, 0)
                }
            };
            NormalBounds {
                width,
                height,
                x,
                y,
            }
        }
    }
}

/// Remembers the window bounds while it is neither maximized nor fullscreen.
pub fn track(window: &Window) {
    if window.is_maximized().unwrap_or(false) || window.is_fullscreen().unwrap_or(false) {
        return;
    }
    let (Ok(size), Ok(position)) = (window.inner_size(), window.outer_position()) else {
        return;
    };
    remember(
        window.app_handle(),
        NormalBounds {
            width: size.width,
            height: size.height,
            x: position.x,
            y: position.y,
        },
    );
}

/// Applies the saved normal bounds and the saved maximize state before the
/// window is shown, so the window never jumps in size after appearing.
/// Returns `Err` on an explicit read or parse error of `window.json`. A
/// missing file is `Ok(())`, not an error. A failed maximize is logged and
/// does not abort the restore.
pub fn restore(app: &AppHandle) -> Result<(), String> {
    let Some(window) = app.get_webview_window(crate::MAIN_WINDOW) else {
        return Ok(());
    };
    let Some(state) = app.try_state::<AppState>() else {
        return Ok(());
    };
    let path = window_state_path(&state.config_dir);
    // First launch: no saved state yet, keep the builder defaults instead
    // of surfacing a read error.
    if !path.exists() {
        return Ok(());
    }
    let saved = load_saved_state(&path)?;
    let monitors = collect_monitor_rects(&window);
    let Some(plan) = resolve_restore_plan(&saved, &monitors) else {
        return Ok(());
    };

    let normal = apply_restore_plan(&window, plan);

    remember(app, normal);
    if saved.maximized {
        if let Err(error) = window.maximize() {
            tracing::warn!(%error, "не удалось развернуть окно до показа");
        }
    }
    Ok(())
}

/// Saves the state on a normal window close. Encrypts with crypto module.
pub fn save(window: &Window) {
    let Some(state) = window.app_handle().try_state::<AppState>() else {
        return;
    };
    let maximized = window.is_maximized().unwrap_or(false);
    let bounds = if maximized {
        last_normal(window.app_handle())
    } else {
        let (Ok(size), Ok(position)) = (window.inner_size(), window.outer_position()) else {
            return;
        };
        Some(NormalBounds {
            width: size.width,
            height: size.height,
            x: position.x,
            y: position.y,
        })
    };
    let Some(bounds) = bounds else {
        return;
    };
    let saved = SavedWindowState {
        width: bounds.width,
        height: bounds.height,
        x: bounds.x,
        y: bounds.y,
        maximized,
    };
    let Ok(raw) = serde_json::to_vec_pretty(&saved) else {
        return;
    };

    let config_dir = &state.config_dir;
    let master = match crypto::load_or_create_master_key(config_dir) {
        Ok(key) => key,
        Err(error) => {
            tracing::warn!(%error, "не удалось загрузить ключ шифрования для window.json");
            return;
        }
    };
    let sealed = match crypto::seal_bytes(&raw, SEAL_CONTEXT, &master) {
        Ok(data) => data,
        Err(error) => {
            tracing::warn!(%error, "не удалось зашифровать window.json");
            return;
        }
    };

    let path = window_state_path(config_dir);
    if let Err(error) = atomic_write(&path, &sealed) {
        tracing::warn!(path = %path.display(), %error, "не удалось сохранить состояние окна");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Temporary directory removed on drop; stands in for `tempfile`, which
    /// is not a direct dependency of this crate.
    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn temp_dir() -> TestTempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is before the epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "laps-window-state-test-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("failed to create temp dir");
        TestTempDir { path }
    }

    #[test]
    fn maximized_window_matches_monitor() {
        let saved = SavedWindowState {
            width: 1920,
            height: 1080,
            x: 0,
            y: 0,
            maximized: true,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        assert!(saved_bounds_look_maximized(&saved, &monitors));
    }

    #[test]
    fn normal_window_does_not_look_maximized() {
        let saved = SavedWindowState {
            width: 980,
            height: 720,
            x: 100,
            y: 100,
            maximized: false,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        assert!(!saved_bounds_look_maximized(&saved, &monitors));
    }

    #[test]
    fn disabled_monitor_is_not_visible() {
        let saved = SavedWindowState {
            width: 900,
            height: 680,
            x: 5000,
            y: 5000,
            maximized: false,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        assert!(!saved_bounds_visible(&saved, &monitors));
    }

    #[test]
    fn negative_coordinates_are_visible() {
        let saved = SavedWindowState {
            width: 900,
            height: 680,
            x: -50,
            y: -50,
            maximized: false,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        assert!(saved_bounds_visible(&saved, &monitors));
    }

    #[test]
    fn window_below_monitor_is_not_visible() {
        // Window fully below the monitor: its bottom edge is below the
        // monitor's bottom edge, so there is no intersection.
        let saved = SavedWindowState {
            width: 900,
            height: 680,
            x: 100,
            y: 1200,
            maximized: false,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        assert!(!saved_bounds_visible(&saved, &monitors));
    }

    #[test]
    fn normal_window_plan_keeps_saved_bounds() {
        // Normal window with visible bounds: the plan keeps the saved
        // size and position, final bounds are the saved ones themselves.
        let saved = SavedWindowState {
            width: 980,
            height: 720,
            x: 100,
            y: 100,
            maximized: false,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        match resolve_restore_plan(&saved, &monitors) {
            Some(RestorePlan::SavedWithSavedPosition {
                width,
                height,
                x,
                y,
            }) => {
                assert_eq!(width, 980);
                assert_eq!(height, 720);
                assert_eq!(x, 100);
                assert_eq!(y, 100);
            }
            _ => panic!("обычное окно должно давать SavedWithSavedPosition"),
        }
    }

    #[test]
    fn maximized_window_plan_falls_back_to_default() {
        // Old maximized window: the plan takes the default + centering,
        // size matches the screen.
        let saved = SavedWindowState {
            width: 1920,
            height: 1080,
            x: 0,
            y: 0,
            maximized: true,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        match resolve_restore_plan(&saved, &monitors) {
            Some(RestorePlan::FallbackWithCenter { width, height }) => {
                assert_eq!(width, FALLBACK_WIDTH);
                assert_eq!(height, FALLBACK_HEIGHT);
            }
            _ => panic!("развёрнутое окно должно давать FallbackWithCenter"),
        }
    }

    #[test]
    fn maximized_flag_survives_normal_saved_bounds() {
        // `save()` stores the last normal bounds while the window is
        // maximized, so maximized=true can arrive with bounds that do not
        // look maximized. The plan must still restore the saved bounds;
        // `restore` maximizes on top of whatever plan was applied.
        let saved = SavedWindowState {
            width: 980,
            height: 720,
            x: 100,
            y: 100,
            maximized: true,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        match resolve_restore_plan(&saved, &monitors) {
            Some(RestorePlan::SavedWithSavedPosition {
                width,
                height,
                x,
                y,
            }) => {
                assert_eq!(width, 980);
                assert_eq!(height, 720);
                assert_eq!(x, 100);
                assert_eq!(y, 100);
            }
            _ => panic!("maximized=true с обычными границами должен давать SavedWithSavedPosition"),
        }
    }

    #[test]
    fn below_minimum_bounds_skip_restore_even_when_maximized() {
        // Untrusted (too small) saved bounds abort the whole restore, even
        // with maximized=true: the window keeps its builder defaults.
        let saved = SavedWindowState {
            width: 800,
            height: 600,
            x: 0,
            y: 0,
            maximized: true,
        };
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        assert!(resolve_restore_plan(&saved, &monitors).is_none());
    }

    #[test]
    fn window_state_path_joins_config_dir() {
        // The path helper joins STATE_FILE to the config.json directory.
        let config_dir = std::path::Path::new("D:\\Apps\\KMAruda LAPS");
        let path = window_state_path(config_dir);
        assert_eq!(path, config_dir.join(STATE_FILE));
    }

    #[test]
    fn disabled_monitor_plan_centers_window() {
        // Monitor disconnected (empty array): do not open the window outside
        // the screens; the plan takes the saved size and centers the window,
        // final bounds come from `outer_position` after centering.
        let saved = SavedWindowState {
            width: 980,
            height: 720,
            x: 5000,
            y: 5000,
            maximized: false,
        };
        let monitors: [MonitorRect; 0] = [];
        match resolve_restore_plan(&saved, &monitors) {
            Some(RestorePlan::SavedWithCenter { width, height }) => {
                assert_eq!(width, 980);
                assert_eq!(height, 720);
            }
            _ => panic!("отключённый монитор должен давать SavedWithCenter"),
        }
    }

    // ── New tests: encrypted roundtrip, legacy migration, tamper handling, key persistence ──

    #[test]
    #[cfg(windows)]
    fn encrypted_roundtrip_save_and_load() {
        let dir = temp_dir();
        let path = window_state_path(dir.path());

        let saved = SavedWindowState {
            width: 1200,
            height: 800,
            x: 50,
            y: 60,
            maximized: false,
        };
        let raw = serde_json::to_vec_pretty(&saved).unwrap();

        // Encrypt and write.
        let master = crypto::load_or_create_master_key(dir.path()).unwrap();
        let sealed = crypto::seal_bytes(&raw, SEAL_CONTEXT, &master).unwrap();
        atomic_write(&path, &sealed).unwrap();

        // The file must start with KMLAPS1 magic.
        let on_disk = fs::read(&path).unwrap();
        assert!(
            on_disk.starts_with(b"KMLAPS1"),
            "файл должен начинаться с KMLAPS1"
        );

        // Load and verify roundtrip.
        let loaded = load_saved_state(&path).unwrap();
        assert_eq!(loaded.width, 1200);
        assert_eq!(loaded.height, 800);
        assert_eq!(loaded.x, 50);
        assert_eq!(loaded.y, 60);
        assert!(!loaded.maximized);
    }

    #[test]
    #[cfg(windows)]
    fn legacy_plaintext_is_migrated_to_encrypted() {
        let dir = temp_dir();
        let path = window_state_path(dir.path());

        let saved = SavedWindowState {
            width: 1024,
            height: 768,
            x: 200,
            y: 300,
            maximized: true,
        };
        let raw = serde_json::to_vec_pretty(&saved).unwrap();

        // Write as legacy plaintext (no KMLAPS1 header).
        fs::write(&path, &raw).unwrap();

        // First load should parse and transparently migrate.
        let loaded = load_saved_state(&path).unwrap();
        assert_eq!(loaded.width, 1024);
        assert_eq!(loaded.height, 768);
        assert_eq!(loaded.x, 200);
        assert_eq!(loaded.y, 300);
        assert!(loaded.maximized);

        // After migration the file on disk must be encrypted.
        let on_disk = fs::read(&path).unwrap();
        assert!(
            on_disk.starts_with(b"KMLAPS1"),
            "после миграции файл должен быть зашифрован"
        );

        // Second load should work from the encrypted form.
        let loaded2 = load_saved_state(&path).unwrap();
        assert_eq!(loaded2.width, 1024);
        assert!(loaded2.maximized);
    }

    #[test]
    #[cfg(windows)]
    fn tampered_encrypted_file_is_quarantined() {
        let dir = temp_dir();
        let path = window_state_path(dir.path());

        let saved = SavedWindowState {
            width: 980,
            height: 720,
            x: 10,
            y: 20,
            maximized: false,
        };
        let raw = serde_json::to_vec_pretty(&saved).unwrap();

        let master = crypto::load_or_create_master_key(dir.path()).unwrap();
        let mut sealed = crypto::seal_bytes(&raw, SEAL_CONTEXT, &master).unwrap();

        // Tamper with the payload (flip a byte after the 8-byte header).
        if sealed.len() > 10 {
            sealed[10] ^= 0xFF;
        }

        atomic_write(&path, &sealed).unwrap();

        // load_saved_state should return Err and quarantine the file.
        let result = load_saved_state(&path);
        assert!(result.is_err(), "подделанный файл должен вызывать ошибку");

        // The corrupt file should have been renamed.
        let corrupt_path = {
            let mut p = path.as_os_str().to_os_string();
            p.push(CORRUPT_SUFFIX);
            PathBuf::from(p)
        };
        assert!(
            corrupt_path.exists(),
            "повреждённый файл должен быть в карантине"
        );
        assert!(
            !path.exists(),
            "оригинальный путь не должен существовать после карантина"
        );
    }

    #[test]
    fn corrupt_plaintext_is_quarantined() {
        let dir = temp_dir();
        let path = window_state_path(dir.path());

        // Write garbage that is neither valid JSON nor KMLAPS1.
        fs::write(&path, b"not json at all").unwrap();

        let result = load_saved_state(&path);
        assert!(result.is_err(), "мусорный файл должен вызывать ошибку");

        let corrupt_path = {
            let mut p = path.as_os_str().to_os_string();
            p.push(CORRUPT_SUFFIX);
            PathBuf::from(p)
        };
        assert!(
            corrupt_path.exists(),
            "мусорный файл должен быть в карантине"
        );
    }

    #[test]
    #[cfg(windows)]
    fn master_key_is_persisted_across_calls() {
        let dir = temp_dir();

        // First call creates the key.
        let key1 = crypto::load_or_create_master_key(dir.path()).unwrap();

        // Second call returns the same key (persisted on disk).
        let key2 = crypto::load_or_create_master_key(dir.path()).unwrap();

        assert_eq!(
            key1[..],
            key2[..],
            "ключ должен быть одинаковым между вызовами"
        );
    }

    #[test]
    #[cfg(windows)]
    fn encrypted_file_with_wrong_context_fails() {
        let dir = temp_dir();
        let path = window_state_path(dir.path());

        let saved = SavedWindowState {
            width: 980,
            height: 720,
            x: 0,
            y: 0,
            maximized: false,
        };
        let raw = serde_json::to_vec_pretty(&saved).unwrap();

        let master = crypto::load_or_create_master_key(dir.path()).unwrap();
        // Seal with a different context.
        let sealed = crypto::seal_bytes(&raw, b"wrong-context", &master).unwrap();
        atomic_write(&path, &sealed).unwrap();

        // load_saved_state uses SEAL_CONTEXT, so decryption should fail.
        let result = load_saved_state(&path);
        assert!(
            result.is_err(),
            "файл с другим контекстом должен вызывать ошибку"
        );
    }

    #[test]
    fn atomic_write_creates_directory_if_needed() {
        let dir = temp_dir();
        let nested = dir.path().join("sub").join("dir");
        let path = nested.join(STATE_FILE);

        let data = b"test data";
        atomic_write(&path, data).unwrap();

        assert!(path.exists());
        assert_eq!(fs::read(&path).unwrap(), data);
    }
}

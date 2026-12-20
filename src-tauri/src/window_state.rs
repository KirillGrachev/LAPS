//! Небольшое сохранение размера/позиции главного окна.
//!
//! Раньше это делал `tauri-plugin-window-state`, но он писал в
//! `app_config_dir()` от `identifier` (`%APPDATA%\com.kmaruda.laps`) и
//! возвращал старую папку. Здесь состояние лежит рядом с `config.json`
//! в `%APPDATA%\KMAruda LAPS`.

use std::fs;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, PhysicalPosition, PhysicalSize, WebviewWindow, Window};

use crate::state::AppState;

const STATE_FILE: &str = "window.json";
const FALLBACK_WIDTH: f64 = 980.0;
const FALLBACK_HEIGHT: f64 = 720.0;
const MIN_WIDTH: u32 = 900;
const MIN_HEIGHT: u32 = 680;
const MAXIMIZE_MARGIN_X: u32 = 32;
const MAXIMIZE_MARGIN_Y: u32 = 80;
const MAXIMIZE_POLL_ATTEMPTS: usize = 70;
const MAXIMIZE_SETTLE_MS: u64 = 120;
const POLL_INTERVAL_MS: u64 = 100;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct SavedWindowState {
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    maximized: bool,
}

#[derive(Debug, Clone, Copy)]
struct NormalBounds {
    width: u32,
    height: u32,
    x: i32,
    y: i32,
}

/// Прямоугольник монитора без привязки к Tauri: чистые тесты.
#[derive(Debug, Clone, Copy)]
struct MonitorRect {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

static NORMAL_BOUNDS: OnceLock<Mutex<Option<NormalBounds>>> = OnceLock::new();

fn normal_bounds() -> &'static Mutex<Option<NormalBounds>> {
    NORMAL_BOUNDS.get_or_init(|| Mutex::new(None))
}

fn remember(bounds: NormalBounds) {
    if let Ok(mut slot) = normal_bounds().lock() {
        *slot = Some(bounds);
    }
}

fn last_normal() -> Option<NormalBounds> {
    normal_bounds().lock().ok().and_then(|slot| *slot)
}

/// Сохранённые границы похожи на развёрнутое окно? Чистые тесты без Tauri.
fn saved_bounds_look_maximized(saved: &SavedWindowState, monitors: &[MonitorRect]) -> bool {
    saved.maximized
        && monitors.iter().any(|monitor| {
            saved.width >= monitor.width.saturating_sub(MAXIMIZE_MARGIN_X)
                && saved.height >= monitor.height.saturating_sub(MAXIMIZE_MARGIN_Y)
        })
}

/// Сохранённые границы видимы на каком-нибудь мониторе? Чистые тесты без Tauri.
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

/// Собирает прямоугольники мониторов из Tauri в чистый `MonitorRect`,
/// чтобы `restore` оперировал только готовыми данными.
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

/// Запоминает границы окна, пока оно не развёрнуто и не fullscreen.
pub fn track(window: &Window) {
    if window.is_maximized().unwrap_or(false) || window.is_fullscreen().unwrap_or(false) {
        return;
    }
    let (Ok(size), Ok(position)) = (window.inner_size(), window.outer_position()) else {
        return;
    };
    remember(NormalBounds {
        width: size.width,
        height: size.height,
        x: position.x,
        y: position.y,
    });
}

/// Восстанавливает нормальные границы до показа окна. Возвращает `true`,
/// если после показа окно нужно развернуть.
pub fn restore(app: &AppHandle) -> bool {
    let Some(window) = app.get_webview_window(crate::MAIN_WINDOW) else {
        return false;
    };
    let Some(state) = app.try_state::<AppState>() else {
        return false;
    };
    let path = state.config_dir.join(STATE_FILE);
    let raw = match fs::read(&path) {
        Ok(raw) => raw,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "не удалось прочитать window.json");
            return false;
        }
    };
    let saved = match serde_json::from_slice::<SavedWindowState>(&raw) {
        Ok(saved) => saved,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "не удалось распарсить window.json");
            return false;
        }
    };
    if saved.width < MIN_WIDTH || saved.height < MIN_HEIGHT {
        return false;
    }

    let monitors = collect_monitor_rects(&window);

    // Старые версии могли сохранить размер уже развёрнутого окна. Если
    // «нормальный» размер совпадает с экраном, берём дефолт, иначе после
    // восстановления получится огромное окно без состояния maximized.
    let looks_like_maximized = saved_bounds_look_maximized(&saved, &monitors);

    let normal = if looks_like_maximized {
        let _ = window.set_size(tauri::Size::Logical(tauri::LogicalSize {
            width: FALLBACK_WIDTH,
            height: FALLBACK_HEIGHT,
        }));
        let _ = window.center();
        NormalBounds {
            width: FALLBACK_WIDTH as u32,
            height: FALLBACK_HEIGHT as u32,
            x: window.outer_position().map(|p| p.x).unwrap_or(0),
            y: window.outer_position().map(|p| p.y).unwrap_or(0),
        }
    } else {
        let _ = window.set_size(tauri::Size::Physical(PhysicalSize::new(
            saved.width,
            saved.height,
        )));

        // Монитор могли отключить: не открываем окно за пределами всех экранов.
        let visible = saved_bounds_visible(&saved, &monitors);

        if visible || monitors.is_empty() {
            let _ = window.set_position(tauri::Position::Physical(PhysicalPosition::new(
                saved.x, saved.y,
            )));
            NormalBounds {
                width: saved.width,
                height: saved.height,
                x: saved.x,
                y: saved.y,
            }
        } else {
            let _ = window.center();
            NormalBounds {
                width: saved.width,
                height: saved.height,
                x: window.outer_position().map(|p| p.x).unwrap_or(0),
                y: window.outer_position().map(|p| p.y).unwrap_or(0),
            }
        }
    };

    remember(normal);
    saved.maximized
}

/// Разворачивает окно только после того, как оно реально показано.
pub fn maximize_after_show(app: AppHandle) {
    std::thread::spawn(move || {
        let Some(window) = app.get_webview_window(crate::MAIN_WINDOW) else {
            return;
        };
        for _ in 0..MAXIMIZE_POLL_ATTEMPTS {
            if window.is_visible().unwrap_or(false) {
                std::thread::sleep(Duration::from_millis(MAXIMIZE_SETTLE_MS));
                let _ = window.maximize();
                return;
            }
            std::thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
        }
    });
}

/// Сохраняет состояние при штатном закрытии окна.
pub fn save(window: &Window) {
    let Some(state) = window.app_handle().try_state::<AppState>() else {
        return;
    };
    let maximized = window.is_maximized().unwrap_or(false);
    let bounds = if maximized {
        last_normal()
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
    let path = state.config_dir.join(STATE_FILE);
    if let Err(error) = fs::write(&path, raw) {
        tracing::warn!(path = %path.display(), %error, "не удалось сохранить состояние окна");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // Окно полностью за пределами монитора снизу: нижняя граница окна ниже
        // нижней границы монитора, значит пересечения нет.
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
}

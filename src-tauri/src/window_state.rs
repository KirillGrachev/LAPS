//! Небольшое сохранение размера/позиции главного окна.
//!
//! Раньше это делал `tauri-plugin-window-state`, но он писал в
//! `app_config_dir()` от `identifier` (`%APPDATA%\com.kmaruda.laps`) и
//! возвращал старую папку. Здесь состояние лежит рядом с `config.json`
//! в `%APPDATA%\KMAruda LAPS`.

use std::fs;
use std::path::PathBuf;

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

/// Путь файла состояния окна рядом с `config.json`.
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

/// Прямоугольник монитора без привязки к Tauri: чистые тесты.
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
    if let Ok(mut slot) = state.last_normal_bounds.lock() {
        *slot = Some(bounds);
    };
}

fn last_normal(app: &AppHandle) -> Option<NormalBounds> {
    let state = app.try_state::<AppState>()?;
    state.last_normal_bounds.lock().ok().and_then(|slot| *slot)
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
/// чтобы `resolve_restore_plan` оперировал только готовыми данными.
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

/// План восстановления: что выставить окну и какие границы запомнить.
/// Чистый enum без Tauri - `resolve_restore_plan` его вычисляет,
/// а `restore` только применяет.
#[derive(Debug, Clone, Copy)]
enum RestorePlan {
    /// Старое развёрнутое окно: дефолт + центрирование,
    /// финальные границы берутся из `outer_position` окна.
    FallbackWithCenter { width: u32, height: u32 },
    /// Сохранённые границы видимы на мониторах: сохранённый размер +
    /// сохранённая позиция, финальные границы - сами сохранённые.
    SavedWithSavedPosition {
        width: u32,
        height: u32,
        x: i32,
        y: i32,
    },
    /// Сохранённые границы вне мониторов (монитор отключён): сохранённый
    /// размер + центрирование, финальные границы из `outer_position`.
    SavedWithCenter { width: u32, height: u32 },
}

/// Чистое вычисление плана восстановления по сохранённым границам и
/// прямоугольникам мониторов. Возвращает `None`, если сохранённые
/// границы меньше допустимого минимума - тогда окно не восстанавливается.
fn resolve_restore_plan(saved: &SavedWindowState, monitors: &[MonitorRect]) -> Option<RestorePlan> {
    if saved.width < MIN_WIDTH || saved.height < MIN_HEIGHT {
        return None;
    }
    // Старые версии могли сохранить размер уже развёрнутого окна. Если
    // «нормальный» размер совпадает с экраном, берём дефолт, иначе после
    // восстановления получится огромное окно без состояния maximized.
    let looks_like_maximized = saved_bounds_look_maximized(saved, monitors);
    if looks_like_maximized {
        return Some(RestorePlan::FallbackWithCenter {
            width: FALLBACK_WIDTH as u32,
            height: FALLBACK_HEIGHT as u32,
        });
    }
    // Мониторы могли отключить: не открываем окно за пределами всех экранов.
    // При пустом массиве мониторов `saved_bounds_visible` всегда `false`,
    // поэтому в этом блоке проверка `visible` избыточна и не нужна.
    // Позиция `(x, y)` вне экрана при отсутствии мониторов - центрирование,
    // не сохранённая позиция за пределами экранов.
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

/// Читает и парсит `window.json`. Чистый парсинг без Tauri.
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
    match serde_json::from_slice::<SavedWindowState>(&raw) {
        Ok(saved) => Ok(saved),
        Err(error) => Err(format!(
            "не удалось распарсить {}: {}",
            path.display(),
            error
        )),
    }
}

/// Применяет план восстановления к окну: выставляет размер/позицию,
/// центрирует при необходимости, читает финальные `outer_position`.
/// Точные вызовы Tauri логируются через `tracing::warn!`.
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

/// Запоминает границы окна, пока оно не развёрнуто и не fullscreen.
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

/// Восстанавливает нормальные границы до показа окна.
/// Возвращает `Ok(true)`, если после показа окно нужно развёрнуть.
/// Возвращает `Ok(false)`, если развёртывать не нужно. Возвращает `Err`,
/// при явной ошибке чтения или парсинга `window.json`. Отсутствие файла
/// - `Ok(false)`, а не ошибка.
pub fn restore(app: &AppHandle) -> Result<bool, String> {
    let Some(window) = app.get_webview_window(crate::MAIN_WINDOW) else {
        return Ok(false);
    };
    let Some(state) = app.try_state::<AppState>() else {
        return Ok(false);
    };
    let path = window_state_path(&state.config_dir);
    let saved = load_saved_state(&path)?;
    let monitors = collect_monitor_rects(&window);
    let Some(plan) = resolve_restore_plan(&saved, &monitors) else {
        return Ok(false);
    };

    let normal = apply_restore_plan(&window, plan);

    remember(app, normal);
    Ok(saved.maximized)
}

/// Разворачивает окно только после того, как оно реально показано.
pub fn maximize_after_show(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let Some(window) = app.get_webview_window(crate::MAIN_WINDOW) else {
            return;
        };
        for _ in 0..MAXIMIZE_POLL_ATTEMPTS {
            if window.is_visible().unwrap_or(false) {
                tokio::time::sleep(Duration::from_millis(MAXIMIZE_SETTLE_MS)).await;
                if let Err(error) = window.maximize() {
                    tracing::warn!(%error, "не удалось развернуть окно после показа");
                }
                return;
            }
            tokio::time::sleep(Duration::from_millis(POLL_INTERVAL_MS)).await;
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
    let path = window_state_path(&state.config_dir);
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

    #[test]
    fn normal_window_plan_keeps_saved_bounds() {
        // Обычное окно с видимыми границами: план сохраняет сохранённый
        // размер и позицию, финальные границы - сами сохранённые.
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
        // Развёрнутое старое окно: план берёт дефолт + центрирование,
        // размер совпадает с экраном.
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
                assert_eq!(width, FALLBACK_WIDTH as u32);
                assert_eq!(height, FALLBACK_HEIGHT as u32);
            }
            _ => panic!("развёрнутое окно должно давать FallbackWithCenter"),
        }
    }

    #[test]
    fn window_state_path_joins_config_dir() {
        // Хелпер пути присоединяет STATE_FILE к каталогу config.json.
        let config_dir = std::path::Path::new("D:\\Apps\\KMAruda LAPS");
        let path = window_state_path(config_dir);
        assert_eq!(path, config_dir.join(STATE_FILE));
    }

    #[test]
    fn disabled_monitor_plan_centers_window() {
        // Монитор отключён (пустой массив): не открываем окно за пределами
        // экранов, план берёт сохранённый размер и центрирует окно, финальные
        // границы - из `outer_position` после центрирования.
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
}

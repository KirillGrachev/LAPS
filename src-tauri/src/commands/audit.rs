//! Audit log commands: read a page and open the log folder.

use tauri::{AppHandle, Manager, State};
use tauri_plugin_opener::OpenerExt;

use crate::error::AppError;
use crate::services::audit::AuditPage;
use crate::state::AppState;

use super::run_blocking;

/// Audit log page (newest entries first).
#[tauri::command]
pub async fn list_audit(
    state: State<'_, AppState>,
    limit: u32,
    offset: u32,
) -> Result<AuditPage, AppError> {
    let logger = state.audit.clone();
    run_blocking(move || logger.list(limit, offset)).await
}

/// Opens the log folder in the system file explorer.
///
/// If `audit.log` does not exist yet, we still open the data directory:
/// the "Log folder" button must not silently do nothing.
#[tauri::command]
pub async fn open_audit_folder(app: AppHandle) -> Result<(), AppError> {
    run_blocking(move || {
        let state = app.state::<AppState>();
        let path = state.audit.log_path();
        let dir = path
            .parent()
            .ok_or_else(|| AppError::Internal("у журнала нет родительского каталога".into()))?;

        state.audit.ensure_dir()?;

        let opener = app.opener();
        let dir_text: String = dir.to_string_lossy().into();
        let result = if path.exists() {
            opener
                .reveal_item_in_dir(&path)
                .or_else(|_| opener.open_path(dir_text.clone(), None::<String>))
        } else {
            opener.open_path(dir_text, None::<String>)
        };

        result.map_err(|e| AppError::Internal(format!("не удалось открыть папку журнала: {e}")))
    })
    .await
}

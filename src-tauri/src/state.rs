//! Shared managed state of the application.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::audit::AuditLogger;
use crate::window_state::NormalBounds;

/// Login session: lives only in process memory, is not persisted to disk
/// and does not survive an app restart (security requirement: authenticate
/// on every sign-in, credentials are never remembered).
pub struct Session {
    /// Human-readable subject for the audit log.
    pub actor: String,
    /// `true` - integrated authentication (SSPI of the current Windows session);
    /// `false` - an explicit account entered at sign-in.
    pub integrated: bool,
    /// Account of an explicit sign-in (bind identifier) when the mode is not SSO.
    pub account: Option<String>,
    /// Password of an explicit sign-in. Kept only in memory, wrapped in
    /// `Zeroizing` (memory is wiped on drop), never written to config or logs.
    pub password: Option<Zeroizing<String>>,
}

/// Shared state available to commands via `State<'_, AppState>`.
///
/// The app does not keep a pool of LDAP connections: each operation opens
/// its own connection authenticated with the current session (SSPI does not
/// support reusing foreign contexts between connections without caching
/// credentials), so only paths, the log, and the login session live in state.
#[derive(Clone)]
pub struct AppState {
    /// App data root: `config.json`, `window.json`; the log lives in `logs`.
    pub config_dir: PathBuf,
    /// Audit log of operations with LAPS passwords.
    pub audit: AuditLogger,
    /// Login session (`None` until successful authentication).
    pub session: Arc<Mutex<Option<Session>>>,
    /// Last password placed on the clipboard: needed to clear the clipboard
    /// when the app closes if the timer did not make it in time.
    /// `RwLock`, not `Mutex`: reading the secret (checking against the
    /// clipboard on close) must not block writing a new secret.
    pub clipboard_secret: Arc<RwLock<Option<Zeroizing<String>>>>,
    /// Normal bounds of the last window: replaces the static `NORMAL_BOUNDS`
    /// in `window_state.rs`. Stored in `AppState`, functions extract it via
    /// `try_state::<AppState>()`. `RwLock`: reading bounds when saving the
    /// window is more frequent than writing when moving/resizing.
    pub(crate) last_normal_bounds: Arc<RwLock<Option<NormalBounds>>>,
}

impl AppState {
    /// State preparation: data folder and audit log.
    ///
    /// The log follows the "Minecraft scheme": the previous run is archived
    /// to gzip, the new run starts with a clean live file.
    pub fn init(app: &AppHandle) -> Result<Self, AppError> {
        let config_dir = resolve_config_dir(app)?;
        let logs_dir = prepare_logs_dir(&config_dir)?;
        let audit = AuditLogger::new(logs_dir);
        audit.migrate_legacy_plaintext();
        audit.archive_previous_run();
        Ok(Self {
            audit,
            config_dir,
            session: Arc::new(Mutex::new(None)),
            clipboard_secret: Arc::new(RwLock::new(None)),
            last_normal_bounds: Arc::new(RwLock::new(None)),
        })
    }
}

/// Log folder: `%APPDATA%\KMAruda LAPS\logs` (on Windows).
///
/// Config and window state stay in the data root, while the live log and its
/// gzip archives live separately so they do not clutter the main app folder.
fn prepare_logs_dir(config_dir: &Path) -> Result<PathBuf, AppError> {
    let logs_dir = config_dir.join("logs");
    fs::create_dir_all(&logs_dir).map_err(|e| {
        AppError::Config(format!(
            "не удалось создать папку журнала {}: {e}",
            logs_dir.display()
        ))
    })?;

    // Move the log out of the data root (old builds) into logs once.
    migrate_log_file(&config_dir.join("audit.log"), &logs_dir.join("audit.log"));
    if let Ok(entries) = fs::read_dir(config_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.starts_with("audit-") && name.ends_with(".log.gz") {
                migrate_log_file(&path, &logs_dir.join(name));
            }
        }
    }

    Ok(logs_dir)
}

fn migrate_log_file(source: &Path, target: &Path) {
    if !source.exists() || target.exists() {
        return;
    }
    match fs::rename(source, target) {
        Ok(()) => tracing::info!(
            from = %source.display(),
            to = %target.display(),
            "файл журнала перенесён в logs"
        ),
        Err(rename_error) => {
            // Copy to a temp file in the same directory and rename only after
            // success: an interrupted copy would otherwise leave an incomplete
            // log, and the next run would treat it as finished.
            let staging = staging_log_path(target);
            match fs::copy(source, &staging).and_then(|_| fs::rename(&staging, target)) {
                Ok(_) => {
                    let _ = fs::remove_file(source);
                    tracing::info!(
                        from = %source.display(),
                        to = %target.display(),
                        "файл журнала скопирован в logs"
                    );
                }
                Err(move_error) => {
                    let _ = fs::remove_file(&staging);
                    tracing::warn!(
                        from = %source.display(),
                        to = %target.display(),
                        rename_error = %rename_error,
                        move_error = %move_error,
                        "не удалось завершить перенос файла журнала в logs"
                    );
                }
            }
        }
    }
}

/// Temp file for an atomic move: in the same directory as the target so the
/// rename stays within one volume.
fn staging_log_path(target: &Path) -> PathBuf {
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("audit.log");
    target.with_file_name(format!(".{file_name}.migrating"))
}

/// Data folder name - matches the product, not the reverse-DNS Tauri identifier.
const DATA_DIR_NAME: &str = "KMAruda LAPS";

/// Legacy identifier directory: builds 2.0-2.2 wrote there.
const LEGACY_DATA_DIR_NAME: &str = "com.kmaruda.laps";

/// Data directory: `%APPDATA%\KMAruda LAPS` (on Windows), log lives in `logs`.
///
/// `appDirectoriesOverride` in `tauri.conf.json` already points the Tauri API
/// (`app_data_dir`, `app_config_dir`, `app_local_data_dir`) at the product
/// folder, so `app_data_dir()` here no longer resolves to the old
/// `com.kmaruda.laps`. The legacy path is built explicitly, otherwise the
/// 2.x migration would stop finding data from previous builds.
fn resolve_config_dir(app: &AppHandle) -> Result<PathBuf, AppError> {
    let base = app.path().data_dir().map_err(|e| {
        AppError::Config(format!(
            "не удалось определить папку данных приложения: {e}"
        ))
    })?;
    let target = base.join(DATA_DIR_NAME);

    let legacy = base.join(LEGACY_DATA_DIR_NAME);
    if legacy != target && legacy.exists() {
        if target.exists() && has_application_data(&target) {
            tracing::info!(
                legacy = %legacy.display(),
                target = %target.display(),
                "каталог данных уже существует - старую папку не трогаю"
            );
        } else if target.exists() {
            // Tauri may create the product directory before setup (e.g. due to
            // appDirectoriesOverride) without writing data there. An empty
            // directory must not block the move from com.kmaruda.laps.
            tracing::warn!(
                legacy = %legacy.display(),
                target = %target.display(),
                "каталог данных существует, но пуст - переношу старые данные"
            );
            if let Err(copy_error) = copy_dir_all(&legacy, &target) {
                tracing::warn!(
                    from = %legacy.display(),
                    to = %target.display(),
                    error = %copy_error,
                    "не удалось перенести данные в существующий каталог - остаюсь в старом"
                );
                return Ok(legacy);
            }
            tracing::info!(
                from = %legacy.display(),
                to = %target.display(),
                "данные перенесены в существующий каталог"
            );
        } else {
            match fs::rename(&legacy, &target) {
                Ok(()) => tracing::info!(
                    from = %legacy.display(),
                    to = %target.display(),
                    "каталог данных перенесён"
                ),
                Err(rename_error) => {
                    tracing::warn!(
                        from = %legacy.display(),
                        to = %target.display(),
                        error = %rename_error,
                        "не удалось переименовать каталог данных - копирую"
                    );
                    // Copy to a temp directory and rename only after success:
                    // an interrupted copy would otherwise leave an incomplete
                    // directory that the next run would treat as finished and
                    // would no longer migrate.
                    let staging = base.join(format!("{DATA_DIR_NAME}.migrating"));
                    if staging.exists() {
                        let _ = fs::remove_dir_all(&staging);
                    }
                    if let Err(copy_error) = copy_dir_all(&legacy, &staging) {
                        let _ = fs::remove_dir_all(&staging);
                        // Do not block startup: keep working in the old
                        // directory and retry the migration on the next start.
                        tracing::warn!(
                            from = %legacy.display(),
                            to = %target.display(),
                            error = %copy_error,
                            "не удалось скопировать каталог данных - остаюсь в старом"
                        );
                        return Ok(legacy);
                    }
                    if let Err(move_error) = fs::rename(&staging, &target) {
                        let _ = fs::remove_dir_all(&staging);
                        if target.exists() {
                            tracing::warn!(
                                error = %move_error,
                                "каталог данных уже создан другим запуском - использую его"
                            );
                            return Ok(target);
                        }
                        tracing::warn!(
                            from = %legacy.display(),
                            to = %target.display(),
                            error = %move_error,
                            "не удалось завершить перенос данных - остаюсь в старом каталоге"
                        );
                        return Ok(legacy);
                    }
                    tracing::info!(
                        from = %legacy.display(),
                        to = %target.display(),
                        "каталог данных скопирован"
                    );
                }
            }
        }
    }

    fs::create_dir_all(&target).map_err(|e| {
        AppError::Config(format!(
            "не удалось создать папку данных {}: {e}",
            target.display()
        ))
    })?;
    Ok(target)
}

/// Checks that the directory already holds application data, not just empty
/// subdirectories created by Tauri.
fn has_application_data(dir: &Path) -> bool {
    ["config.json", "window.json", "audit.log"]
        .iter()
        .any(|name| dir.join(name).is_file())
        || dir.join("logs").join("audit.log").is_file()
}

/// Recursive copy for the case when rename is unavailable (e.g. the
/// directories are on different volumes).
///
/// Do not resolve symlinks while walking: take `symlink_metadata`, otherwise
/// a directory symlink would drag the recursion outside the source (on Windows
/// `file_type` resolves the link). A file symlink is copied by content, a
/// directory symlink is skipped - the migration must not walk foreign
/// directories.
fn copy_dir_all(source: &Path, target: &Path) -> io::Result<()> {
    fs::create_dir_all(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let file_type = fs::symlink_metadata(entry.path())?.file_type();
        let destination = target.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_all(&entry.path(), &destination)?;
        } else if file_type.is_symlink() {
            // Resolve the link to tell a file from a directory: directories
            // outside the source are skipped, files are copied by content.
            if fs::metadata(entry.path())
                .map(|meta| meta.is_dir())
                .unwrap_or(false)
            {
                continue;
            }
            fs::copy(entry.path(), destination)?;
        } else {
            fs::copy(entry.path(), destination)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moves_old_audit_files_into_logs_subdirectory() {
        let root =
            std::env::temp_dir().join(format!("kmaruda-laps-logs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("temp root");
        fs::write(root.join("audit.log"), "old live log").expect("live log");
        fs::write(root.join("audit-2026-01-01-120000.log.gz"), "old archive").expect("archive");
        fs::write(root.join("config.json"), "{}").expect("config");

        let logs = prepare_logs_dir(&root).expect("logs dir");

        assert_eq!(logs, root.join("logs"));
        assert!(logs.join("audit.log").exists());
        assert!(logs.join("audit-2026-01-01-120000.log.gz").exists());
        assert!(!root.join("audit.log").exists());
        assert!(!root.join("audit-2026-01-01-120000.log.gz").exists());
        assert!(root.join("config.json").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn distinguishes_empty_directories_from_migrated_data() {
        let root =
            std::env::temp_dir().join(format!("kmaruda-laps-data-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("logs")).expect("empty logs dir");
        assert!(!has_application_data(&root));

        fs::write(root.join("logs").join("audit.log"), "audit").expect("audit log");
        assert!(has_application_data(&root));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copies_nested_directory_without_symlinks() {
        let root =
            std::env::temp_dir().join(format!("kmaruda-laps-copy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("source");
        fs::create_dir_all(source.join("nested")).expect("source dirs");
        fs::write(source.join("root.txt"), "root").expect("root file");
        fs::write(source.join("nested").join("inner.txt"), "inner").expect("inner file");

        let target = root.join("target");
        copy_dir_all(&source, &target).expect("copy");

        assert_eq!(fs::read(target.join("root.txt")).expect("root"), b"root");
        assert_eq!(
            fs::read(target.join("nested").join("inner.txt")).expect("inner"),
            b"inner"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn migrate_log_file_moves_source_and_skips_existing_target() {
        let root =
            std::env::temp_dir().join(format!("kmaruda-laps-migrate-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("root");

        let source = root.join("audit.log");
        let target = root.join("logs").join("audit.log");
        fs::create_dir_all(target.parent().expect("logs")).expect("logs dir");
        fs::write(&source, "old log").expect("source");

        migrate_log_file(&source, &target);

        assert!(target.exists());
        assert!(!source.exists());
        assert_eq!(fs::read(&target).expect("target"), b"old log");
        assert!(!root.join("logs").join(".audit.log.migrating").exists());

        // If the target already exists: do not touch the source, keep the
        // target content.
        fs::write(&source, "new log").expect("source again");
        fs::write(&target, "kept log").expect("target again");
        migrate_log_file(&source, &target);
        assert_eq!(fs::read(&target).expect("target"), b"kept log");
        assert_eq!(fs::read(&source).expect("source"), b"new log");

        let _ = fs::remove_dir_all(&root);
    }
}

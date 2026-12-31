//! Shared managed state of the application.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, RwLock,
};

use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::audit::AuditLogger;
use crate::services::clipboard::{ClipboardShutdown, ClipboardTracker};
use crate::services::config::{AppConfig, ConnectionIdentity};
use crate::window_state::NormalBounds;

/// Login session: lives only in process memory, is not persisted to disk
/// and does not survive an app restart (security requirement: authenticate
/// on every sign-in, credentials are never remembered).
pub struct Session {
    pub(crate) connection: ConnectionIdentity,
    pub(crate) generation: u64,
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

/// A successful write: exact text, Windows sequence, lease ticket and owner HWND.
pub(crate) type ClipboardSecret = (Zeroizing<String>, Option<u32>, u64, usize);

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
    /// Serializes connection-setting writes and session snapshots, not network work.
    pub(crate) connection_gate: Arc<tokio::sync::Mutex<()>>,
    /// Invalidates an outstanding login when settings or session change.
    pub(crate) generation: Arc<AtomicU64>,
    /// One serialized lease for successful clipboard writes and expiry.
    pub(crate) clipboard_secret: Arc<Mutex<ClipboardTracker<ClipboardSecret>>>,
    /// UI close gate independent of the clipboard lock, including pending writes.
    pub(crate) clipboard_shutdown: Arc<ClipboardShutdown>,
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
            connection_gate: Arc::new(tokio::sync::Mutex::new(())),
            generation: Arc::new(AtomicU64::new(0)),
            clipboard_secret: Arc::new(Mutex::new(ClipboardTracker::default())),
            clipboard_shutdown: Arc::new(ClipboardShutdown::default()),
            last_normal_bounds: Arc::new(RwLock::new(None)),
        })
    }
}

impl AppState {
    /// Called while holding connection_gate. Drops the old session and
    /// invalidates any login that has not finished yet.
    pub(crate) fn invalidate_session(&self) -> Option<Session> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Check the current disk configuration before any credential can be
    /// cloned. This also covers changes made outside save_config.
    pub(crate) fn revoke_mismatched_session(&self, config: &AppConfig) -> bool {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .is_some_and(|session| !session.connection.matches(config))
        {
            self.generation.fetch_add(1, Ordering::SeqCst);
            drop(guard.take());
            true
        } else {
            false
        }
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

/// Test-only override of the data directory: the debug build reads
/// `KMARUDA_LAPS_TEST_DATA_DIR` and uses it as the app data root instead of
/// `%APPDATA%\KMAruda LAPS`. Release builds ignore the variable completely -
/// it is not even read, so a shipped app always keeps the standard location.
/// The helpers below exist only in debug/test builds so a release build has
/// no dead code and never touches the variable. The env name itself is only
/// needed where the variable is actually read (debug builds), so it stays out
/// of release test builds too.
#[cfg(debug_assertions)]
const TEST_DATA_DIR_ENV: &str = "KMARUDA_LAPS_TEST_DATA_DIR";

/// Validates the override value: it must be a non-empty absolute path, so a
/// misconfiguration fails loudly instead of silently writing data elsewhere.
#[cfg(any(test, debug_assertions))]
fn parse_test_data_dir(raw: &str) -> Result<PathBuf, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Config(
            "KMARUDA_LAPS_TEST_DATA_DIR не может быть пустым - укажите абсолютный путь к папке данных".to_string(),
        ));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(AppError::Config(format!(
            "KMARUDA_LAPS_TEST_DATA_DIR должен быть абсолютным путём, получено: {trimmed}"
        )));
    }
    Ok(path)
}

/// Resolves the override for the build type: in release the value is ignored
/// without validation; in debug an invalid value is an error. `debug_build`
/// is a parameter so the release behaviour is unit-testable on any build.
#[cfg(any(test, debug_assertions))]
fn resolve_test_data_dir(
    raw: Option<String>,
    debug_build: bool,
) -> Result<Option<PathBuf>, AppError> {
    if !debug_build {
        return Ok(None);
    }
    match raw {
        None => Ok(None),
        Some(value) => parse_test_data_dir(&value).map(Some),
    }
}

/// Reads the override from the environment. In release builds the variable is
/// never touched, so a stray env var cannot redirect a shipped app.
#[cfg(debug_assertions)]
pub(crate) fn test_data_dir_override() -> Result<Option<PathBuf>, AppError> {
    // `debug_build = true` is correct: the release wrapper below never calls
    // this function.
    resolve_test_data_dir(std::env::var(TEST_DATA_DIR_ENV).ok(), true)
}

#[cfg(not(debug_assertions))]
pub(crate) fn test_data_dir_override() -> Result<Option<PathBuf>, AppError> {
    Ok(None)
}

/// Tracing log directory: `<data root>/logs`, same root rules as
/// `resolve_config_dir`. In debug builds the test override redirects the log
/// directory as well, so `app.log` lands inside the isolated data directory
/// and a test run writes nothing to `%APPDATA%`; release builds always use
/// `%APPDATA%\KMAruda LAPS\logs` and never read the variable. `debug_build`
/// is a parameter so both behaviours are unit-testable on any build.
pub(crate) fn resolve_tracing_log_dir(
    appdata: &Path,
    override_dir: Option<&Path>,
    debug_build: bool,
) -> PathBuf {
    if debug_build {
        if let Some(dir) = override_dir {
            return dir.join("logs");
        }
    }
    appdata.join(DATA_DIR_NAME).join("logs")
}

/// Data directory: `%APPDATA%\KMAruda LAPS` (on Windows), log lives in `logs`.
///
/// `appDirectoriesOverride` in `tauri.conf.json` already points the Tauri API
/// (`app_data_dir`, `app_config_dir`, `app_local_data_dir`) at the product
/// folder, so `app_data_dir()` here no longer resolves to the old
/// `com.kmaruda.laps`. The legacy path is built explicitly, otherwise the
/// 2.x migration would stop finding data from previous builds.
fn resolve_config_dir(app: &AppHandle) -> Result<PathBuf, AppError> {
    if let Some(dir) = test_data_dir_override()? {
        tracing::warn!(
            dir = %dir.display(),
            "используется тестовая папка данных (KMARUDA_LAPS_TEST_DATA_DIR)"
        );
        fs::create_dir_all(&dir).map_err(|e| {
            AppError::Config(format!(
                "не удалось создать тестовую папку данных {}: {e}",
                dir.display()
            ))
        })?;
        return Ok(dir);
    }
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

    #[test]
    fn test_data_dir_override_rejects_empty_values() {
        for raw in ["", "   "] {
            let error = parse_test_data_dir(raw).expect_err("empty value must fail");
            assert!(error.to_string().contains("не может быть пустым"));
        }
    }

    #[test]
    fn test_data_dir_override_rejects_relative_paths() {
        let error = parse_test_data_dir("relative/dir").expect_err("relative path must fail");
        assert!(error.to_string().contains("абсолютным путём"));
    }

    #[test]
    fn test_data_dir_override_accepts_absolute_path_with_padding() {
        let absolute = std::env::temp_dir();
        let padded = format!("  {}  ", absolute.display());
        let resolved = parse_test_data_dir(&padded).expect("trimmed absolute path");
        assert_eq!(resolved, absolute);
    }

    #[test]
    fn release_build_ignores_test_data_dir_entirely() {
        // debug_build = false emulates the release build: the value must be
        // ignored without validation, even an invalid one.
        let resolved =
            resolve_test_data_dir(Some("relative".to_string()), false).expect("release ignores");
        assert!(resolved.is_none());
    }

    #[test]
    fn debug_build_resolves_valid_override_and_none_without_variable() {
        let absolute = std::env::temp_dir();
        let resolved = resolve_test_data_dir(Some(absolute.to_string_lossy().into_owned()), true)
            .expect("valid override");
        assert_eq!(resolved, Some(absolute));

        let resolved = resolve_test_data_dir(None, true).expect("no override set");
        assert!(resolved.is_none());
    }

    #[test]
    fn tracing_log_dir_follows_override_in_debug() {
        let appdata = Path::new("C:\\Users\\test\\AppData\\Roaming");
        let override_dir = Path::new("D:\\isolated\\data");

        let redirected = resolve_tracing_log_dir(appdata, Some(override_dir), true);
        assert_eq!(redirected, override_dir.join("logs"));

        let without_override = resolve_tracing_log_dir(appdata, None, true);
        assert_eq!(without_override, appdata.join(DATA_DIR_NAME).join("logs"));
    }

    #[test]
    fn tracing_log_dir_ignores_override_in_release() {
        let appdata = Path::new("C:\\Users\\test\\AppData\\Roaming");
        let override_dir = Path::new("D:\\isolated\\data");

        let resolved = resolve_tracing_log_dir(appdata, Some(override_dir), false);
        assert_eq!(resolved, appdata.join(DATA_DIR_NAME).join("logs"));
    }
}

#[cfg(test)]
mod connection_session_tests {
    use super::*;

    fn fixture() -> (AppState, AppConfig) {
        let config = AppConfig {
            ldap_url: "ldap://dc.demo.test:389".into(),
            base_dn: "DC=demo,DC=test".into(),
            ..Default::default()
        };
        let dir = PathBuf::from("synthetic-session-tests-unused");
        let state = AppState {
            audit: AuditLogger::new(dir.clone()),
            config_dir: dir,
            session: Arc::new(Mutex::new(Some(Session {
                connection: ConnectionIdentity::from_config(&config).expect("fixture identity"),
                generation: 0,
                actor: "synthetic actor".into(),
                integrated: true,
                account: None,
                password: None,
            }))),
            connection_gate: Arc::new(tokio::sync::Mutex::new(())),
            generation: Arc::new(AtomicU64::new(0)),
            clipboard_secret: Arc::new(Mutex::new(ClipboardTracker::default())),
            clipboard_shutdown: Arc::new(ClipboardShutdown::default()),
            last_normal_bounds: Arc::new(RwLock::new(None)),
        };
        (state, config)
    }

    #[test]
    fn rejects_changed_endpoint_base_tls_or_demo_mode() {
        let changes: [fn(&mut AppConfig); 5] = [
            |c| c.ldap_url = "ldap://other.demo.test:389".into(),
            |c| c.ldap_url = "ldaps://dc.demo.test:636".into(),
            |c| c.base_dn = "OU=other,DC=demo,DC=test".into(),
            |c| c.allow_invalid_tls = true,
            |c| c.test_mode = true,
        ];
        for change in changes {
            let (state, mut config) = fixture();
            change(&mut config);
            assert!(state.revoke_mismatched_session(&config));
            assert!(state.session.lock().expect("lock").is_none());
            assert_eq!(state.generation(), 1);
            // Rechecking a revoked session cannot silently recreate it.
            assert!(!state.revoke_mismatched_session(&config));
        }
    }

    #[test]
    fn preserves_nonsecurity_settings_and_effective_start_tls() {
        let (state, mut config) = fixture();
        config.audit_enabled = !config.audit_enabled;
        config.clipboard_clear_seconds = 42;
        config.use_start_tls = !config.use_start_tls;
        config.ldap_url.push('/');
        assert!(!state.revoke_mismatched_session(&config));
        assert!(state.session.lock().expect("lock").is_some());
        assert_eq!(state.generation(), 0);
        let identity = ConnectionIdentity::from_config(&config).expect("identity");
        identity.apply(&mut config);
        assert!(config.use_start_tls);
    }

    #[test]
    fn invalidation_cancels_pending_login_even_without_session() {
        let (state, _) = fixture();
        assert!(state.invalidate_session().is_some());
        let pending_generation = state.generation();
        assert!(state.invalidate_session().is_none());
        assert_ne!(state.generation(), pending_generation);
    }
}

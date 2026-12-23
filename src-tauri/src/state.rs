//! Общее управляемое состояние приложения.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::audit::AuditLogger;
use crate::window_state::NormalBounds;

/// Сессия входа: живёт только в памяти процесса, не сохраняется на диск
/// и не переживает перезапуск приложения (требование безопасности:
/// аутентификация при каждом входе, учётные данные не запоминаются).
pub struct Session {
    /// Человекочитаемый субъект для журнала аудита.
    pub actor: String,
    /// `true` - интегрированная аутентификация (SSPI текущей сессии Windows);
    /// `false` - явная учётная запись, введённая при входе.
    pub integrated: bool,
    /// Учётная запись явного входа (bind identifier), если режим не SSO.
    pub account: Option<String>,
    /// Пароль явного входа. Хранится только в памяти, обёрнут в `Zeroizing`
    /// (память затирается при удалении), никогда не пишется в конфиг/журналы.
    pub password: Option<Zeroizing<String>>,
}

/// Общее состояние, доступное командам через `State<'_, AppState>`.
///
/// Приложение не держит пул LDAP-соединений: каждая операция открывает
/// собственное соединение с аутентификацией текущей сессии (SSPI не
/// поддерживает повторное использование чужих контекстов между
/// соединениями без кеширования кредов), поэтому в состоянии живут
/// только пути, журнал и сессия входа.
#[derive(Clone)]
pub struct AppState {
    /// Корень данных приложения: `config.json`, `window.json`; журнал - в `logs`.
    pub config_dir: PathBuf,
    /// Журнал аудита операций с паролями LAPS.
    pub audit: AuditLogger,
    /// Сессия входа (`None` до успешной аутентификации).
    pub session: Arc<Mutex<Option<Session>>>,
    /// Последний пароль, положенный в буфер обмена: нужен, чтобы очистить
    /// буфер при закрытии приложения, если таймер не успел.
    pub clipboard_secret: Arc<Mutex<Option<Zeroizing<String>>>>,
    /// Нормальные границы последнего окна: заменяет статический `NORMAL_BOUNDS`
    /// в `window_state.rs`. Хранится в `AppState`, функции извлекают его
    /// через `try_state::<AppState>()`.
    pub(crate) last_normal_bounds: Arc<Mutex<Option<NormalBounds>>>,
}

impl AppState {
    /// Подготовка состояния: папка данных и журнал аудита.
    ///
    /// Журнал - «схема Minecraft»: прошлый запуск уходит в gzip-архив,
    /// новый запуск начинает чистый живой файл.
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
            clipboard_secret: Arc::new(Mutex::new(None)),
            last_normal_bounds: Arc::new(Mutex::new(None)),
        })
    }
}

/// Папка журнала: `%APPDATA%\KMAruda LAPS\logs` (на Windows).
///
/// Конфиг и состояние окна остаются в корне данных, а живой журнал и его
/// gzip-архивы живут отдельно, чтобы не засорять основную папку приложения.
fn prepare_logs_dir(config_dir: &Path) -> Result<PathBuf, AppError> {
    let logs_dir = config_dir.join("logs");
    fs::create_dir_all(&logs_dir).map_err(|e| {
        AppError::Config(format!(
            "не удалось создать папку журнала {}: {e}",
            logs_dir.display()
        ))
    })?;

    // Один раз переносим журнал из корня данных (старые сборки) в logs.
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
        Err(rename_error) => match fs::copy(source, target) {
            Ok(_) => {
                let _ = fs::remove_file(source);
                tracing::info!(
                    from = %source.display(),
                    to = %target.display(),
                    "файл журнала скопирован в logs"
                );
            }
            Err(copy_error) => tracing::warn!(
                from = %source.display(),
                to = %target.display(),
                rename_error = %rename_error,
                copy_error = %copy_error,
                "не удалось перенести файл журнала в logs"
            ),
        },
    }
}

/// Имя папки данных - как у продукта, а не reverse-DNS identifier Tauri.
const DATA_DIR_NAME: &str = "KMAruda LAPS";

/// Каталог старого identifier: туда писали сборки 2.0-2.2.
const LEGACY_DATA_DIR_NAME: &str = "com.kmaruda.laps";

/// Каталог данных: `%APPDATA%\KMAruda LAPS` (на Windows), журнал - в `logs`.
///
/// `appDirectoriesOverride` в `tauri.conf.json` уже направляет Tauri-API
/// (`app_data_dir`, `app_config_dir`, `app_local_data_dir`) в продуктную
/// папку, поэтому `app_data_dir()` здесь больше не указывает на старый
/// `com.kmaruda.laps`. Старый путь строим явно, иначе миграция 2.x
/// перестала бы находить данные предыдущих сборок.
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
            // Tauri может создать продуктный каталог раньше setup (например,
            // из-за appDirectoriesOverride), не записав туда данных. Пустой
            // каталог не должен блокировать перенос из com.kmaruda.laps.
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
                    // Копируем во временный каталог и переименовываем только
                    // после успеха: иначе оборванное копирование оставит
                    // неполный каталог, который следующий запуск примет за
                    // готовый и больше не мигрирует.
                    let staging = base.join(format!("{DATA_DIR_NAME}.migrating"));
                    if staging.exists() {
                        let _ = fs::remove_dir_all(&staging);
                    }
                    if let Err(copy_error) = copy_dir_all(&legacy, &staging) {
                        let _ = fs::remove_dir_all(&staging);
                        // Не блокируем запуск: продолжаем работать в старом
                        // каталоге и повторим миграцию при следующем старте.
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

/// Признак того, что в каталоге уже есть данные приложения, а не только
/// созданные Tauri пустые подкаталоги.
fn has_application_data(dir: &Path) -> bool {
    ["config.json", "window.json", "audit.log"]
        .iter()
        .any(|name| dir.join(name).is_file())
        || dir.join("logs").join("audit.log").is_file()
}

/// Рекурсивное копирование для случая, когда rename недоступен
/// (например, каталоги на разных томах).
fn copy_dir_all(source: &Path, target: &Path) -> io::Result<()> {
    fs::create_dir_all(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let destination = target.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_all(&entry.path(), &destination)?;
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
}

//! Локальный журнал аудита операций с паролями LAPS.
//!
//! Принципиальная позиция: аудит пишется **из Rust-команд**, а не из
//! фронтенда. Журнал, который ведёт UI, тривиально обходится и не
//! выдерживает никакой проверки безопасником. Здесь каждая операция
//! чтения/сброса пароля журналируется на бэкенде до возврата результата.
//!
//! Формат файла - строки фиксированной ширины, зашифрованные DPAPI
//! (Windows, контекст текущего пользователя) и закодированные в base64:
//!
//! ```text
//! # KMAruda LAPS audit log
//! # время | действие | код | компьютер | тип LAPS | субъект | подробности
//! KMENC1:<base64 DPAPI>
//! ```
//!
//! Внутри зашифрованной строки колонки разделены ` | `; подробности
//! (могут содержать что угодно) - всегда последняя колонка, при записи
//! в них заменяется ` | ` на ` / `. Старые незашифрованные строки и битые
//! данные читаются/пропускаются без падения.
//!
//! Ротация в стиле Minecraft `latest.log`: каждый запуск приложения
//! пишет живой `audit.log`, а при старте файл прошлого запуска пакуется
//! в gzip-архив `audit-<метка времени>.log.gz (хранится не более 14
//! архивов). Чрезмерно большой живой файл внутри одного запуска
//! архивируется так же. Чтение и пагинация - сквозные по живому файлу
//! и всем архивам.
//!
//! Важно: в журнал **никогда** не попадает значение пароля - только факт
//! операции, целевой компьютер, субъект и результат.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;

use serde::{Deserialize, Serialize};
use tracing::warn;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::secure;

/// Префикс/суффикс имени gzip-архива прошлых запусков:
/// `audit-2026-10-05-134207.log.gz` (как latest.log в Minecraft: текущий
/// запуск пишет живой файл, прошлые уходят в архив).
const ARCHIVE_PREFIX: &str = "audit-";
const ARCHIVE_SUFFIX: &str = ".log.gz";
/// Сколько архивов храним; старее - удаляем.
const MAX_ARCHIVES: usize = 14;
/// Защита от аномальных объёмов внутри одного запуска: превысив, файл
/// тоже уходит в архив и журнал продолжается с чистого листа.
const MID_RUN_MAX_BYTES: u64 = 10 * 1024 * 1024;
const LOG_FILE: &str = "audit.log";

/// Шапка файла: пишется один раз при создании, поясняет колонки.
const FILE_HEADER: &str = "# KMAruda LAPS audit log\n# время | действие | код | компьютер | тип LAPS | субъект | подробности";

/// Ширины колонок (символов) для ровного табличного вида.
const W_TS: usize = 30;
const W_ACTION: usize = 16;
const W_CODE: usize = 18;
const W_TARGET: usize = 18;
const W_FLAVOR: usize = 17;
const W_ACTOR: usize = 30;

/// Тип журналируемого действия.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// Успешное чтение пароля LAPS.
    Search,
    /// Чтение завершилось ошибкой (не найден, нет прав, нет данных...).
    SearchFailed,
    /// Успешный сброс/продление срока истечения.
    Rotate,
    /// Ошибка сброса/продления срока.
    RotateFailed,
    /// Инженер скопировал пароль в буфер обмена.
    Copy,
    /// Сохранение конфигурации подключения.
    ConfigSaved,
    /// Успешный вход в приложение.
    Login,
    /// Выход (стирание сессии из памяти).
    Logout,
    /// Проверка подключения.
    ConnectionTest,
}

impl AuditAction {
    /// Стабильный токен для файла журнала и контракта IPC.
    pub fn token(&self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::SearchFailed => "search_failed",
            Self::Rotate => "rotate",
            Self::RotateFailed => "rotate_failed",
            Self::Copy => "copy",
            Self::ConfigSaved => "config_saved",
            Self::Login => "login",
            Self::Logout => "logout",
            Self::ConnectionTest => "connection_test",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "search" => Self::Search,
            "search_failed" => Self::SearchFailed,
            "rotate" => Self::Rotate,
            "rotate_failed" => Self::RotateFailed,
            "copy" => Self::Copy,
            "config_saved" => Self::ConfigSaved,
            "login" => Self::Login,
            "logout" => Self::Logout,
            "connection_test" => Self::ConnectionTest,
            _ => return None,
        })
    }
}

/// Запись журнала (контракт IPC для таблицы в UI).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    /// Момент события, RFC 3339 с локальным смещением.
    pub ts: String,
    /// Субъект: `DOMAIN\user@WORKSTATION` (SSO) или учётная запись входа.
    pub actor: String,
    pub action: AuditAction,
    /// Целевой компьютер (имя или DN) либо `-`.
    pub target: String,
    /// Вариант LAPS, если определён (`legacy` / `windows_plain` / ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flavor: Option<String>,
    /// Код результата: `OK` или стабильный код ошибки.
    pub code: String,
    /// Краткие подробности (текст ошибки, режим сброса). Без секретов.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Страница журнала для UI.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPage {
    /// Записи от новейших к старейшим.
    pub entries: Vec<AuditEvent>,
    /// Всего записей в журнале (для пагинации).
    pub total: usize,
}

/// RFC 3339 (`2026-10-05T13:42:07.123+03:00`) → читаемый вид
/// (`2026-10-05 13:42:07.123 +03:00`) с нормализацией дроби до
/// миллисекунд: ширина колонки времени всегда постоянна.
fn pretty_ts(rfc: &str) -> String {
    crate::services::laps::time::pretty_timestamp(rfc)
}

/// Обратное преобразование: читаемый вид → RFC 3339 (миллисекунды)
/// для контракта UI. Нечитаемые строки → `None`.
/// Парсим в `DateTime<FixedOffset>`: спецификатор `%:z` требует
/// присутствия смещения в контексте форматирования.
fn machine_ts(pretty: &str) -> Option<String> {
    crate::services::laps::time::machine_timestamp(pretty)
}

/// Колонка фиксированной ширины: обрезка с «…» либо добивка пробелами.
fn column(value: &str, width: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() > width {
        let head: String = chars.into_iter().take(width - 1).collect();
        format!("{head}…")
    } else {
        format!("{value:<width$}")
    }
}

/// Сборка строки журнала.
/// Разделитель колонок не должен встречаться внутри подробностей.
fn format_line(event: &AuditEvent) -> String {
    let flavor = event.flavor.as_deref().unwrap_or("-");
    let mut line = format!(
        "{} | {} | {} | {} | {} | {}",
        column(&pretty_ts(&event.ts), W_TS),
        column(event.action.token(), W_ACTION),
        column(&event.code, W_CODE),
        column(&event.target, W_TARGET),
        column(flavor, W_FLAVOR),
        column(&event.actor, W_ACTOR),
    );
    if let Some(details) = event
        .details
        .as_deref()
        .map(str::trim)
        .filter(|details| !details.is_empty())
    {
        line.push_str(" | ");
        line.push_str(&details.replace(" | ", " / "));
    }
    line
}

/// Разбор строки журнала; битые/чужие строки → `None` (пропускаются).
/// Наследие rc-сборок: JSONL с тем же контрактом полей.
/// Старые записи продолжают читаться (и в UI, и в пагинации).
fn parse_line(line: &str) -> Option<AuditEvent> {
    let raw = line.trim_end();
    if raw.is_empty() || raw.starts_with('#') {
        return None;
    }
    let decrypted = match secure::open_text(raw) {
        Ok(Some(text)) => text,
        Ok(None) => Zeroizing::new(raw.to_string()),
        Err(e) => {
            warn!(error = %e, "пропущена нерасшифрованная строка журнала аудита");
            return None;
        }
    };
    let line = decrypted.as_str();
    if line.starts_with('{') {
        return serde_json::from_str::<AuditEvent>(line).ok();
    }
    let mut parts = line.splitn(7, " | ").map(str::trim);
    let ts = machine_ts(parts.next()?)?;
    let action = AuditAction::from_token(parts.next()?)?;
    let code = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let flavor = parts
        .next()
        .map(|value| (!value.is_empty() && value != "-").then(|| value.to_string()))?;
    let actor = parts.next()?.to_string();
    let details = parts
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if code.is_empty() || actor.is_empty() {
        return None;
    }
    Some(AuditEvent {
        ts,
        actor,
        action,
        target,
        flavor,
        code,
        details,
    })
}

#[derive(Clone)]
pub struct AuditLogger {
    dir: PathBuf,
    /// Сериализует запись/ротацию/чтение: команды Tauri могут выполняться
    /// параллельно, а файл журнала один.
    lock: Arc<Mutex<()>>,
}

/// Событие с ключом сортировки для ограниченного буфера в `list`.
struct KeptEvent {
    ts: String,
    seq: usize,
    event: AuditEvent,
}

impl PartialEq for KeptEvent {
    fn eq(&self, other: &Self) -> bool {
        self.ts == other.ts && self.seq == other.seq
    }
}

impl Eq for KeptEvent {}

impl PartialOrd for KeptEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for KeptEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.ts.cmp(&other.ts).then(self.seq.cmp(&other.seq))
    }
}

impl AuditLogger {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            lock: Arc::new(Mutex::new(())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn log_path(&self) -> PathBuf {
        self.dir.join(LOG_FILE)
    }

    /// Создаёт каталог журнала на диске, если его ещё нет.
    pub fn ensure_dir(&self) -> Result<(), AppError> {
        fs::create_dir_all(&self.dir)
            .map_err(|e| AppError::Audit(format!("не удалось создать каталог журнала: {e}")))
    }

    /// Дописывает событие. Ошибка записи не должна ронять основную
    /// операцию (чтение пароля важнее журнала) - только warn в трейсинг.
    pub fn append(&self, mut event: AuditEvent) {
        let _guard = self.lock();
        if event.ts.is_empty() {
            event.ts = crate::services::laps::time::now_rfc3339_local();
        }
        if let Err(e) = self.append_inner(&event) {
            warn!(error = %e, "не удалось записать событие аудита");
        }
    }

    /// Конструктор события с текущей меткой времени.
    pub fn event(
        actor: String,
        action: AuditAction,
        target: String,
        code: impl Into<String>,
    ) -> AuditEvent {
        AuditEvent {
            ts: crate::services::laps::time::now_rfc3339_local(),
            actor,
            action,
            target,
            flavor: None,
            code: code.into(),
            details: None,
        }
    }

    fn append_inner(&self, event: &AuditEvent) -> Result<(), AppError> {
        fs::create_dir_all(&self.dir)?;
        let path = self.log_path();
        self.rotate_if_needed(&path)?;

        let fresh = !path.exists();
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| AppError::Audit(format!("не удалось открыть {LOG_FILE}: {e}")))?;
        // Файл мог существовать, но быть пустым (создан другим процессом или остался
        // после аварии) — шапку пишем и в этом случае.
        let needs_header = fresh || file.metadata().map(|m| m.len() == 0).unwrap_or(false);
        let line = Zeroizing::new(format_line(event));
        let sealed = secure::seal_text(&line)?;
        // Собираем шапку + зашифрованную строку + перевод строки в один буфер
        // и пишем одним write_all: запись атомарнее, единый блок уходит в файл.
        let mut buf = Vec::with_capacity(if needs_header {
            FILE_HEADER.len() + 1 + sealed.len() + 1
        } else {
            sealed.len() + 1
        });
        if needs_header {
            buf.extend_from_slice(FILE_HEADER.as_bytes());
            buf.push(b'\n');
        }
        buf.extend_from_slice(sealed.as_bytes());
        buf.push(b'\n');
        file.write_all(&buf)
            .map_err(|e| AppError::Audit(format!("не удалось записать в {LOG_FILE}: {e}")))?;
        // Не делаем fsync на каждую строку: это дорого при массовых операций.
        // Данные уходят в ОС-кэш, а штатное закрытие вызывает flush().
        Ok(())
    }

    /// Сбрасывает журнал на диск при штатном закрытии приложения.
    pub fn flush(&self) {
        let _guard = self.lock();
        if let Ok(file) = OpenOptions::new().append(true).open(self.log_path()) {
            let _ = file.sync_all();
        }
    }

    /// Если текущий файл перерос предел одного запуска - архивируем его
    /// gzip'ом и продолжаем с чистого листа.
    fn rotate_if_needed(&self, path: &Path) -> Result<(), AppError> {
        let Ok(meta) = fs::metadata(path) else {
            return Ok(());
        };
        if meta.len() < MID_RUN_MAX_BYTES {
            return Ok(());
        }
        self.archive_current("перерос предел запуска")
    }

    /// Архивация журнала ПРЕДЫДУЩЕГО запуска: вызывается при старте
    /// приложения. Живой `audit.log` пакуется в `audit-<метка>.log.gz`,
    /// новый запуск начинает пустой файл - читать актуальное легко,
    /// а история не раздувает дисковое количество текста.
    pub fn archive_previous_run(&self) {
        let _guard = self.lock();
        let path = self.log_path();
        let Ok(meta) = fs::metadata(&path) else {
            return;
        };
        if meta.len() == 0 {
            return;
        }
        if let Err(e) = self.archive_current("новый запуск приложения") {
            warn!(error = %e, "не удалось архивировать журнал прошлого запуска");
        }
    }

    /// Шифрует остаточные plaintext-записи журнала (живой `audit.log` и
    /// gzip-архивы прошлых запусков) в DPAPI (`KMENC1:`). Вызывается при
    /// старте приложения ДО `archive_previous_run`, чтобы журнал прошлого
    /// запуска не ушёл в архив в незашифрованном виде. Идемпотентно:
    /// зашифрованные и служебные строки не трогаются, а если plaintext-строк
    /// нет - файл не перезаписывается. Ошибка одного носителя не прерывает
    /// миграцию остальных.
    pub fn migrate_legacy_plaintext(&self) {
        let _guard = self.lock();
        for path in self.archives() {
            if let Err(e) = self.migrate_file(&path) {
                warn!(error = %e, path = %path.display(), "миграция архива журнала не удалась");
            }
        }
        let live = self.log_path();
        if let Err(e) = self.migrate_file(&live) {
            warn!(error = %e, path = %live.display(), "миграция audit.log не удалась");
        }
    }

    /// Потоково читает носитель (живой файл или gzip-архив), шифрует все
    /// plaintext-строки (не пустые, не comments, без префикса `KMENC1:`) и
    /// атомарно подменяет файл через временный файл + rename в том же каталоге.
    /// Каждая записанная строка завершается `\n`: файл без финального перевода
    /// строки получит его. Если plaintext-строк не нашлось, файл нетронут.
    fn migrate_file(&self, path: &Path) -> Result<(), AppError> {
        if !path.exists() {
            return Ok(());
        }
        let is_archive = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| name.ends_with(ARCHIVE_SUFFIX))
            .unwrap_or(false);

        let reader: Box<dyn BufRead> = if is_archive {
            let file = File::open(path)
                .map_err(|e| AppError::Audit(format!("не удалось открыть архив: {e}")))?;
            Box::new(BufReader::new(GzDecoder::new(file)))
        } else {
            let file = File::open(path)
                .map_err(|e| AppError::Audit(format!("не удалось прочитать журнал: {e}")))?;
            Box::new(BufReader::new(file))
        };

        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(LOG_FILE);
        let temp = path.with_file_name(format!("{file_name}.migrate-{}.tmp", std::process::id()));

        let changed = if is_archive {
            let file = File::create(&temp)
                .map_err(|e| AppError::Audit(format!("не удалось создать временный файл: {e}")))?;
            let mut encoder = GzEncoder::new(file, Compression::default());
            let changed = Self::write_migrated_lines(reader, &mut encoder)?;
            encoder
                .finish()
                .map_err(|e| AppError::Audit(format!("не удалось завершить запись архива: {e}")))?;
            changed
        } else {
            let mut file = File::create(&temp)
                .map_err(|e| AppError::Audit(format!("не удалось создать временный файл: {e}")))?;
            let changed = Self::write_migrated_lines(reader, &mut file)?;
            file.sync_all()
                .map_err(|e| AppError::Audit(format!("не удалось сбросить временный файл: {e}")))?;
            changed
        };
        if !changed {
            let _ = fs::remove_file(&temp);
            return Ok(());
        }

        if let Err(e) = fs::rename(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(AppError::Audit(format!("не удалось подменить журнал: {e}")));
        }
        tracing::info!(path = %path.display(), "plaintext-строки журнала зашифрованы");
        Ok(())
    }

    /// Потоково читает строки носителя и пишет их в `writer` по одной,
    /// шифруя plaintext-строки; возвращает, менялась ли хотя бы одна строка.
    fn write_migrated_lines<W: Write>(
        reader: Box<dyn BufRead>,
        writer: &mut W,
    ) -> Result<bool, AppError> {
        let mut changed = false;
        for line in reader.lines() {
            let line =
                line.map_err(|e| AppError::Audit(format!("не удалось прочитать журнал: {e}")))?;
            let trimmed = line.trim_end();
            let payload: String = if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with(secure::ENCRYPTED_PREFIX)
            {
                line
            } else {
                match secure::seal_text(trimmed) {
                    Ok(sealed) => {
                        changed |= sealed != trimmed;
                        sealed
                    }
                    Err(e) => {
                        warn!(error = %e, "строка журнала оставлена без шифрования");
                        trimmed.to_owned()
                    }
                }
            };
            writer
                .write_all(payload.as_bytes())
                .map_err(|e| AppError::Audit(format!("не удалось записать временный файл: {e}")))?;
            writer
                .write_all(b"\n")
                .map_err(|e| AppError::Audit(format!("не удалось записать временный файл: {e}")))?;
        }
        Ok(changed)
    }

    /// Пакует текущий `audit.log` в gzip-архив с меткой времени и удаляет
    /// исходный файл; затем применяет политику хранения архивов.
    /// Маловероятный конфликт имён (две ротации в одну секунду): уточняем.
    fn archive_current(&self, reason: &str) -> Result<(), AppError> {
        let path = self.log_path();
        let stamp = crate::services::laps::time::archive_stamp_local();
        let archive = self
            .dir
            .join(format!("{ARCHIVE_PREFIX}{stamp}{ARCHIVE_SUFFIX}"));
        let archive = if archive.exists() {
            self.dir.join(format!(
                "{ARCHIVE_PREFIX}{stamp}-{}{ARCHIVE_SUFFIX}",
                std::process::id()
            ))
        } else {
            archive
        };

        let source = File::open(&path).map_err(|e| {
            AppError::Audit(format!("не удалось открыть журнал для архивации: {e}"))
        })?;
        let out = File::create(&archive)
            .map_err(|e| AppError::Audit(format!("не удалось создать архив журнала: {e}")))?;
        let mut encoder = GzEncoder::new(out, Compression::default());
        std::io::copy(&mut BufReader::new(source), &mut encoder)
            .map_err(|e| AppError::Audit(format!("не удалось упаковать журнал: {e}")))?;
        encoder
            .finish()
            .map_err(|e| AppError::Audit(format!("не удалось завершить архив журнала: {e}")))?;
        fs::remove_file(&path)
            .map_err(|e| AppError::Audit(format!("не удалось удалить упакованный журнал: {e}")))?;

        tracing::info!(archive = %archive.display(), reason, "журнал аудита архивирован");
        self.prune_archives();
        Ok(())
    }

    /// Архивы от новых к старым (метка времени в имени сортируется лексически).
    fn archives(&self) -> Vec<PathBuf> {
        let Ok(read_dir) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut archives: Vec<PathBuf> = read_dir
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .map(|name| name.starts_with(ARCHIVE_PREFIX) && name.ends_with(ARCHIVE_SUFFIX))
                    .unwrap_or(false)
            })
            .collect();
        archives.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
        archives
    }

    /// Политика хранения: не более `MAX_ARCHIVES` архивов.
    fn prune_archives(&self) {
        for stale in self.archives().into_iter().skip(MAX_ARCHIVES) {
            if let Err(e) = fs::remove_file(&stale) {
                warn!(path = %stale.display(), error = %e, "не удалось удалить старый архив журнала");
            }
        }
    }

    /// Читает страницу журнала (новые сверху) ПО ВСЕМ НОСИТЕЛЯМ: живой
    /// файл текущего запуска плюс gzip-архивы прошлых запусков. Пагинация
    /// сквозная: offset/limit считаются по объединённому списку.
    ///
    /// Журнал одного запуска невелик; архивы распаковываются потоково,
    /// битые строки пропускаются.
    /// Источники в порядке «старые генерации → новые»: архивы от
    /// старейшего к новейшему, затем живой файл текущего запуска.
    /// Внутри файла строки идут в порядке записи.
    /// Newest first: после реверса последовательности «старые→новые»
    /// стабильная сортировка по убыванию ts сохраняет для совпадающих
    /// меток порядок «новее записано - выше в выдаче».
    pub fn list(&self, limit: u32, offset: u32) -> Result<AuditPage, AppError> {
        let _guard = self.lock();
        let limit = limit.clamp(1, 500) as usize;
        let offset = offset as usize;

        let keep = offset.saturating_add(limit);
        let mut total = 0usize;
        let mut seq = 0usize;
        // Журнал может быть большим, а для страницы нужны только `offset + limit`
        // самых новых событий: держим их в ограниченном буфере, а не весь журнал.
        let mut kept: BinaryHeap<Reverse<KeptEvent>> = BinaryHeap::new();
        let mut sources: Vec<PathBuf> = self.archives();
        sources.reverse();
        sources.push(self.log_path());

        for path in sources {
            let reader: Box<dyn BufRead> = match path
                .file_name()
                .and_then(|name| name.to_str())
                .map(|name| name.ends_with(ARCHIVE_SUFFIX))
                .unwrap_or(false)
            {
                true => {
                    let Ok(file) = File::open(&path) else {
                        continue;
                    };
                    Box::new(BufReader::new(GzDecoder::new(file)))
                }
                false => {
                    let Ok(file) = File::open(&path) else {
                        continue;
                    };
                    Box::new(BufReader::new(file))
                }
            };
            let mut skipped = 0u32;
            for line in reader.lines() {
                let Ok(line) = line else { continue };
                match parse_line(&line) {
                    Some(event) => {
                        total += 1;
                        seq += 1;
                        let item = KeptEvent {
                            ts: event.ts.clone(),
                            seq,
                            event,
                        };
                        if kept.len() < keep {
                            kept.push(Reverse(item));
                        } else {
                            let newer = match kept.peek() {
                                Some(Reverse(smallest)) => {
                                    (item.ts.as_str(), item.seq)
                                        > (smallest.ts.as_str(), smallest.seq)
                                }
                                None => true,
                            };
                            if newer {
                                kept.pop();
                                kept.push(Reverse(item));
                            }
                        }
                    }
                    None if !line.trim().is_empty() && !line.starts_with('#') => skipped += 1,
                    None => {}
                }
            }
            if skipped > 0 {
                warn!(
                    skipped,
                    path = %path.display(),
                    "пропущены нечитаемые строки журнала аудита"
                );
            }
        }

        let mut events: Vec<KeptEvent> = kept.into_vec().into_iter().map(|Reverse(e)| e).collect();
        events.sort_by(|a, b| b.ts.cmp(&a.ts).then(b.seq.cmp(&a.seq)));
        let entries = events
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|e| e.event)
            .collect();
        Ok(AuditPage { entries, total })
    }
}

/// Субъект операции для журнала.
///
/// Интегрированная аутентификация: домен и пользователь текущей сессии
/// Windows (`USERDOMAIN\USERNAME@COMPUTERNAME`) - те же сведения, что видит
/// контроллер домена в своих журналах, что позволяет коррелировать события.
/// Явный вход: учётная запись, введённая на экране входа.
pub fn current_actor(use_integrated_auth: bool, bind_dn: Option<&str>) -> String {
    if !use_integrated_auth {
        return bind_dn
            .map(str::to_string)
            .unwrap_or_else(|| "unknown-bind".to_string());
    }
    let user = match (env_or("USERDOMAIN"), env_or("USERNAME")) {
        (Some(domain), Some(name)) => format!("{domain}\\{name}"),
        (None, Some(name)) => name,
        _ => current_user_fallback(),
    };
    match env_or("COMPUTERNAME") {
        Some(machine) => format!("{user}@{machine}"),
        None => user,
    }
}

fn env_or(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

#[cfg(not(windows))]
fn current_user_fallback() -> String {
    env_or("USER").unwrap_or_else(|| "unknown".to_string())
}

/// На Windows USERDOMAIN/USERNAME практически всегда установлены;
/// страховка - имя из окружения процесса.
#[cfg(windows)]
fn current_user_fallback() -> String {
    env_or("USERNAME").unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("kmaruda-laps-audit-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(windows)]
    #[test]
    fn migrate_file_encrypts_plaintext_and_preserves_structure() {
        let dir = temp_dir("migrate-encrypt");
        let log = dir.join(LOG_FILE);
        fs::write(&log, "# заголовок\nlegacy-line-1\n\nlegacy-line-2\n").unwrap();

        let logger = AuditLogger::new(dir.clone());
        logger.migrate_legacy_plaintext();

        let content = fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "# заголовок");
        assert!(lines[1].starts_with(crate::services::secure::ENCRYPTED_PREFIX));
        assert_eq!(lines[2], "");
        assert!(lines[3].starts_with(crate::services::secure::ENCRYPTED_PREFIX));
        assert!(!content.contains("legacy-line-1"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_legacy_plaintext_is_idempotent() {
        let dir = temp_dir("migrate-idempotent");
        let log = dir.join(LOG_FILE);
        fs::write(&log, "# comment\nlegacy-line-1\nlegacy-line-2\n").unwrap();

        let logger = AuditLogger::new(dir.clone());
        logger.migrate_legacy_plaintext();
        let first = fs::read_to_string(&log).unwrap();
        logger.migrate_legacy_plaintext();
        let second = fs::read_to_string(&log).unwrap();

        assert_eq!(first, second);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn migrate_legacy_plaintext_handles_gzip_archive() {
        let dir = temp_dir("migrate-gzip");
        let archive_path = dir.join(format!("{ARCHIVE_PREFIX}20260101-120000{ARCHIVE_SUFFIX}"));
        let plaintext = "# header\nlegacy-archive-line-1\nlegacy-archive-line-2\n";
        let file = File::create(&archive_path).unwrap();
        let mut encoder = GzEncoder::new(file, Compression::default());
        encoder.write_all(plaintext.as_bytes()).unwrap();
        encoder.finish().unwrap();

        let logger = AuditLogger::new(dir.clone());
        logger.migrate_legacy_plaintext();

        let file = File::open(&archive_path).unwrap();
        let mut decoded = String::new();
        BufReader::new(GzDecoder::new(file))
            .read_to_string(&mut decoded)
            .unwrap();
        let lines: Vec<&str> = decoded.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "# header");
        assert!(lines[1].starts_with(crate::services::secure::ENCRYPTED_PREFIX));
        assert!(lines[2].starts_with(crate::services::secure::ENCRYPTED_PREFIX));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_appends_do_not_lose_events() {
        let logger = Arc::new(AuditLogger::new(temp_dir("concurrent")));
        let mut handles = Vec::new();
        for worker in 0..4 {
            let logger = Arc::clone(&logger);
            handles.push(std::thread::spawn(move || {
                for index in 0..25 {
                    logger.append(AuditLogger::event(
                        format!("worker-{worker}"),
                        AuditAction::Login,
                        format!("event-{index}"),
                        "OK",
                    ));
                }
            }));
        }
        for handle in handles {
            handle.join().expect("audit worker");
        }

        let page = logger.list(500, 0).expect("audit page");
        assert_eq!(page.total, 100);
        assert_eq!(page.entries.len(), 100);
    }

    #[test]
    fn appends_and_lists_events_newest_first() {
        let dir = temp_dir("list");
        let logger = AuditLogger::new(dir.clone());

        for i in 0..5 {
            logger.append(AuditLogger::event(
                "TEST\\user@PC".into(),
                AuditAction::Search,
                format!("WS{i:02}"),
                "OK",
            ));
        }
        let page = logger.list(10, 0).expect("страница");
        assert_eq!(page.total, 5);
        assert_eq!(page.entries.first().unwrap().target, "WS04");
        assert_eq!(page.entries.last().unwrap().target, "WS00");

        let page = logger.list(2, 2).expect("страница");
        assert_eq!(page.total, 5);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[0].target, "WS02");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    /// Два события с одинаковым ts: последнее записанное событие
    /// идёт первым в выдаче «newest first».
    fn same_ts_events_ordered_newest_written_first() {
        let dir = temp_dir("same-ts");
        let logger = AuditLogger::new(dir.clone());
        let ts = "2026-10-05T13:42:07.123+03:00";

        logger.append(AuditEvent {
            ts: ts.into(),
            actor: "TEST\\user@PC".into(),
            action: AuditAction::Search,
            target: "WS01".into(),
            flavor: None,
            code: "OK".into(),
            details: None,
        });
        logger.append(AuditEvent {
            ts: ts.into(),
            actor: "TEST\\user@PC".into(),
            action: AuditAction::Search,
            target: "WS02".into(),
            flavor: None,
            code: "OK".into(),
            details: None,
        });

        let page = logger.list(10, 0).expect("страница");
        assert_eq!(page.total, 2);
        assert_eq!(
            page.entries[0].target, "WS02",
            "новее записанное событие идёт первым"
        );
        assert_eq!(page.entries[1].target, "WS01");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn latest_page_is_correct_on_large_history() {
        let dir = temp_dir("list-large");
        let logger = AuditLogger::new(dir.clone());
        for i in 0..600 {
            logger.append(AuditLogger::event(
                "TEST\\user@PC".into(),
                AuditAction::Search,
                format!("WS{i:04}"),
                "OK",
            ));
        }

        let page = logger.list(10, 0).expect("страница");
        assert_eq!(page.total, 600);
        assert_eq!(page.entries.len(), 10);
        assert_eq!(page.entries.first().unwrap().target, "WS0599");
        assert_eq!(page.entries.last().unwrap().target, "WS0590");

        let page = logger.list(10, 590).expect("страница");
        assert_eq!(page.total, 600);
        assert_eq!(page.entries.len(), 10);
        assert_eq!(page.entries.first().unwrap().target, "WS0009");
        assert_eq!(page.entries.last().unwrap().target, "WS0000");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_is_written_into_existing_empty_log() {
        let dir = temp_dir("list-empty-header");
        let logger = AuditLogger::new(dir.clone());
        fs::write(logger.log_path(), "").expect("пустой журнал");
        logger.append(AuditLogger::event(
            "TEST\\user@PC".into(),
            AuditAction::Search,
            "WS01".into(),
            "OK",
        ));

        let content = fs::read_to_string(logger.log_path()).expect("чтение журнала");
        assert!(content.starts_with(FILE_HEADER));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    /// Шапка + одна запись. На Windows строка файла зашифрована DPAPI и не
    /// содержит открытых имён; круговой прогон «файл → событие» сохраняет поля.
    fn file_lines_are_encrypted_and_roundtrip() {
        let dir = temp_dir("format");
        let logger = AuditLogger::new(dir.clone());
        logger.append(AuditEvent {
            ts: "2026-10-05T13:42:07.123+03:00".into(),
            actor: "KMARUDA\\ivanov@HELP-01".into(),
            action: AuditAction::SearchFailed,
            target: "ws99".into(),
            flavor: None,
            code: "COMPUTER_NOT_FOUND".into(),
            details: Some("Компьютер не найден | проверьте имя".into()),
        });

        let content = fs::read_to_string(logger.log_path()).expect("чтение");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with('#'));
        let line = lines[2];
        #[cfg(windows)]
        {
            assert!(line.starts_with(secure::ENCRYPTED_PREFIX), "{line}");
            assert!(!line.contains("COMPUTER_NOT_FOUND"), "{line}");
            assert!(!line.contains("ws99"), "{line}");
            assert!(!line.contains("ivanov"), "{line}");
        }
        #[cfg(not(windows))]
        {
            assert!(
                line.starts_with("2026-10-05 13:42:07.123 +03:00 | "),
                "{line}"
            );
            assert!(
                line.contains("| search_failed    | COMPUTER_NOT_FOUND | ws99"),
                "{line}"
            );
            assert!(!line.splitn(7, " | ").nth(6).unwrap().contains(" | "));
        }

        let parsed = parse_line(line).expect("разбор");
        assert_eq!(parsed.ts, "2026-10-05T13:42:07.123+03:00");
        assert_eq!(parsed.action, AuditAction::SearchFailed);
        assert_eq!(parsed.code, "COMPUTER_NOT_FOUND");
        assert_eq!(parsed.target, "ws99");
        assert_eq!(parsed.flavor, None);
        assert_eq!(parsed.actor, "KMARUDA\\ivanov@HELP-01");
        assert_eq!(
            parsed.details.as_deref(),
            Some("Компьютер не найден / проверьте имя")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_legacy_plaintext_lines() {
        let line = "2026-10-05 13:42:07.123 +03:00 | search           | OK               | WS01               | windows_plain     | KMARUDA\\ivanov@HELP-01";
        let parsed = parse_line(line).expect("legacy plaintext");
        assert_eq!(parsed.target, "WS01");
        assert_eq!(parsed.actor, "KMARUDA\\ivanov@HELP-01");
        assert_eq!(parsed.action, AuditAction::Search);
    }

    #[test]
    fn skips_corrupted_and_foreign_lines() {
        let dir = temp_dir("corrupt");
        let logger = AuditLogger::new(dir.clone());
        logger.append(AuditLogger::event(
            "A\\b@C".into(),
            AuditAction::Copy,
            "WS01".into(),
            "OK",
        ));
        let mut content = fs::read_to_string(logger.log_path()).unwrap();
        content.push_str("{ старый json из первой версии }\nслучайный мусор\n");
        fs::write(logger.log_path(), content).unwrap();

        let page = logger.list(10, 0).expect("страница");
        assert_eq!(
            page.total, 1,
            "битые строки пропускаются, валидная читается"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    /// Микросекунды нормализуются до миллисекунд, целые секунды
    /// получают явную дробь: ширина колонки всегда постоянна.
    /// Битый ввод не парсится.
    fn pretty_and_machine_timestamps_roundtrip_to_millis() {
        let rfc = "2026-01-31T09:00:00.005-05:00";
        assert_eq!(machine_ts(&pretty_ts(rfc)).as_deref(), Some(rfc));
        assert_eq!(
            machine_ts(&pretty_ts("2026-01-31T09:00:00+03:00")).as_deref(),
            Some("2026-01-31T09:00:00.000+03:00")
        );
        assert_eq!(
            pretty_ts("2026-01-31T09:00:00.123456+03:00"),
            "2026-01-31 09:00:00.123 +03:00"
        );
        assert_eq!(machine_ts("мусор"), None);
    }

    #[test]
    /// «Прошлый запуск»: три события в живом файле.
    /// Старт «нового запуска»: живой файл ушёл в gzip-архив.
    /// Архив пустой не читается как события, но старые доступны через list.
    /// Текущий запуск пишет новый живой файл; пагинация сквозная:
    /// сначала новые события живого файла, затем архивные.
    fn archives_previous_run_and_paginates_across_archives() {
        let dir = temp_dir("archive");
        let logger = AuditLogger::new(dir.clone());

        for i in 0..3 {
            logger.append(AuditLogger::event(
                "OLD\run@PC".into(),
                AuditAction::Search,
                format!("OLD{i}"),
                "OK",
            ));
        }
        assert!(logger.log_path().exists());

        logger.archive_previous_run();
        assert!(!logger.log_path().exists(), "живой файл упакован");
        let archives = logger.archives();
        assert_eq!(archives.len(), 1);
        assert!(archives[0]
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with(".log.gz"));

        let page = logger.list(10, 0).expect("страница из архива");
        assert_eq!(page.total, 3);
        assert_eq!(page.entries[0].target, "OLD2");

        for i in 0..4 {
            logger.append(AuditLogger::event(
                "NEW\run@PC".into(),
                AuditAction::Copy,
                format!("NEW{i}"),
                "OK",
            ));
        }
        let page = logger.list(10, 0).expect("сквозная страница");
        assert_eq!(page.total, 7);
        assert_eq!(page.entries[0].target, "NEW3");
        assert_eq!(page.entries[6].target, "OLD0");

        let page = logger.list(3, 4).expect("смещение в архив");
        assert_eq!(page.entries[0].target, "OLD2");
        assert_eq!(page.entries[2].target, "OLD0");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serializes_ipc_contract_in_camel_case() {
        let event = AuditEvent {
            ts: "2026-10-05T14:00:00+03:00".into(),
            actor: "KMARUDA\\ivanov@HELP-01".into(),
            action: AuditAction::RotateFailed,
            target: "WS01".into(),
            flavor: Some("windows_plain".into()),
            code: "PERMISSION_DENIED".into(),
            details: Some("rc=50".into()),
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["action"], "rotate_failed");
        assert_eq!(json["code"], "PERMISSION_DENIED");
        assert!(json.get("details").is_some());

        let event = AuditLogger::event("a".into(), AuditAction::Search, "WS01".into(), "OK");
        let json = serde_json::to_value(&event).unwrap();
        assert!(json.get("flavor").is_none(), "None-поля не сериализуются");
        assert!(json.get("details").is_none());
    }

    #[test]
    /// Интегрированный режим: строка непустая в любом окружении.
    fn actor_uses_environment_or_bind_dn() {
        assert_eq!(
            current_actor(false, Some("CN=svc-laps,OU=Service,DC=company,DC=ru")),
            "CN=svc-laps,OU=Service,DC=company,DC=ru"
        );
        assert!(!current_actor(true, None).is_empty());
    }
}

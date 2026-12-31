//! Local audit log for LAPS password operations.
//!
//! Core principle: auditing is written **from Rust commands**, not from
//! the frontend. A log kept by the UI is trivially bypassed and fails
//! any security review. Here every password read/reset operation is
//! logged on the backend before the result is returned.
//!
//! File format - fixed-width lines encrypted with DPAPI
//! (Windows, current user context) and base64-encoded:
//!
//! ```text
//! # KMAruda LAPS audit log
//! # time | action | code | computer | LAPS type | subject | details
//! KMENC1:<base64 DPAPI>
//! ```
//!
//! Inside the encrypted line the columns are separated by ` | `; details
//! (may contain anything) are always the last column, and on write ` | `
//! inside them is replaced with ` / `. Old unencrypted lines and broken
//! data are read/skipped without failing.
//!
//! Minecraft-style `latest.log` rotation: every app run writes a live
//! `audit.log`, and at startup the previous run's file is packed into a
//! gzip archive `audit-<timestamp>.log.gz` (at most 14 archives are kept).
//! An oversized live file within a single run is archived the same way.
//! Reading and pagination span the live file and all archives.
//!
//! Important: the password value **never** enters the log - only the fact
//! of the operation, the target computer, the subject and the result.

mod model;
mod reader;
pub use model::{AuditAction, AuditEvent, AuditPage};

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;

use tracing::warn;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::services::secure;
use reader::{read_bounded_line, AuditLine};

/// Prefix/suffix of the gzip archive name for past runs:
/// `audit-2026-10-05-134207.log.gz` (like Minecraft's latest.log: the
/// current run writes the live file, past runs go to the archive).
const ARCHIVE_PREFIX: &str = "audit-";
const ARCHIVE_SUFFIX: &str = ".log.gz";
/// How many archives to keep; older ones are deleted.
const MAX_ARCHIVES: usize = 14;
/// Bound directory enumeration even if unexpected files accumulate.
const MAX_ARCHIVE_SCAN_ENTRIES: usize = 4096;
/// Guard against anomalous volumes within one run: once exceeded, the file
/// also goes to the archive and the log continues from a clean slate.
const MID_RUN_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Bound one physical record; ordinary sealed events are much smaller.
/// A longer legacy record remains on disk but the view marks it unreadable.
const MAX_AUDIT_RECORD_BYTES: usize = 1024 * 1024;
/// Twice the normal rotation limit leaves headroom for the last append and
/// legacy media while bounding decompression under the logger mutex.
const MAX_AUDIT_SOURCE_BYTES: usize = 2 * MID_RUN_MAX_BYTES as usize;
const LOG_FILE: &str = "audit.log";

/// File header: written once at creation, explains the columns.
const FILE_HEADER: &str = "# KMAruda LAPS audit log\n# время | действие | код | компьютер | тип LAPS | субъект | подробности";

/// Column widths (in characters) for a neat tabular look.
const W_TS: usize = 30;
const W_ACTION: usize = 16;
const W_CODE: usize = 18;
const W_TARGET: usize = 18;
const W_FLAVOR: usize = 17;
const W_ACTOR: usize = 30;

/// RFC 3339 (`2026-10-05T13:42:07.123+03:00`) → readable form
/// (`2026-10-05 13:42:07.123 +03:00`) with the fraction normalized to
/// milliseconds: the time column width stays constant.
fn pretty_ts(rfc: &str) -> String {
    crate::services::laps::time::pretty_timestamp(rfc)
}

/// Reverse conversion: readable form → RFC 3339 (milliseconds)
/// for the UI contract. Unreadable strings → `None`.
/// We parse into `DateTime<FixedOffset>`: the `%:z` specifier requires
/// the offset to be present in the formatting context.
fn machine_ts(pretty: &str) -> Option<String> {
    crate::services::laps::time::machine_timestamp(pretty)
}

/// Fixed-width column: truncation with "…" or padding with spaces.
fn column(value: &str, width: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() > width {
        let head: String = chars.into_iter().take(width - 1).collect();
        format!("{head}…")
    } else {
        format!("{value:<width$}")
    }
}

/// Field sanitization for the one-line-per-event format.
///
/// Every field passes through this (code, ts, target, flavor, actor,
/// details). Control characters (newlines, tabs) would split the record
/// into forged physical lines, and `|` inside a field shifts the columns
/// when `parse_line` splits on `" | "`, letting a caller masquerade an
/// entry. Control characters become `_`, every `|` becomes `/` (this also
/// normalizes the `" | "` separator to `" / "`).
fn sanitize_field(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    cleaned.replace('|', "/")
}

fn format_line(event: &AuditEvent) -> String {
    let flavor = event.flavor.as_deref().unwrap_or("-");
    let mut line = format!(
        "{} | {} | {} | {} | {} | {}",
        column(&sanitize_field(&pretty_ts(&event.ts)), W_TS),
        column(event.action.token(), W_ACTION),
        column(&sanitize_field(&event.code), W_CODE),
        column(&sanitize_field(&event.target), W_TARGET),
        column(&sanitize_field(flavor), W_FLAVOR),
        column(&sanitize_field(&event.actor), W_ACTOR),
    );
    if let Some(details) = event
        .details
        .as_deref()
        .map(str::trim)
        .filter(|details| !details.is_empty())
    {
        line.push_str(" | ");
        line.push_str(&sanitize_field(details));
    }
    line
}

/// Parsing a log line; broken/foreign lines → `None` (skipped).
/// Legacy of rc builds: JSONL with the same field contract.
/// Old entries remain readable (both in the UI and in pagination).
fn parse_line(line: &str) -> Option<AuditEvent> {
    let raw = line.trim_end();
    if raw.is_empty() || raw.starts_with('#') {
        return None;
    }
    let decrypted = match secure::open_text(raw) {
        Ok(Some(text)) => text,
        Ok(None) => Zeroizing::new(raw.to_string()),
        // A bad sealed record is counted by the reader; do not log its
        // raw error (or emit one warning per row on a damaged medium).
        Err(_) => return None,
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
    /// Serializes append/rotation/read: Tauri commands may run
    /// in parallel, but there is only one log file.
    lock: Arc<Mutex<()>>,
    /// Full sorted audit list in delivery order (newest on top). Built
    /// on the first `list`, then served without touching the media.
    /// Commands get a logger clone per call, so `Arc` shares the cache
    /// between clones and the inner `Mutex` allows mutation under `&self`.
    /// Reads and resets happen only under the main `lock`.
    cache: Arc<Mutex<Option<Arc<Vec<AuditEvent>>>>>,
}

/// Event with a sort key (`ts`, `seq`) for `list`.
struct KeptEvent {
    ts: String,
    seq: usize,
    event: AuditEvent,
}

/// Only complete scans authorize retention deletion.
#[derive(Default)]
struct ArchiveInventory {
    paths: Vec<PathBuf>,
    incomplete: bool,
}

/// Recognize archive names generated by current and historical releases.
/// Both the diagnostic collector and audit inventory use this allowlist.
pub(super) fn archive_name(name: &str) -> bool {
    let Some(value) = name
        .strip_prefix(ARCHIVE_PREFIX)
        .and_then(|s| s.strip_suffix(ARCHIVE_SUFFIX))
    else {
        return false;
    };
    use time::{macros::format_description, PrimitiveDateTime};

    if !value.is_ascii() {
        return false;
    }
    let valid_suffix = |suffix: &str| {
        suffix.is_empty()
            || suffix.strip_prefix('-').is_some_and(|pid| {
                !pid.is_empty() && pid.len() <= 10 && pid.bytes().all(|b| b.is_ascii_digit())
            })
    };
    if let Some(suffix) = value.strip_prefix("unknown") {
        return valid_suffix(suffix);
    }
    // Historical archives used a compact YYYYMMDD date. Both formats
    // represent the same timestamp and optional process suffix.
    let formats = [
        (
            15,
            format_description!("[year][month][day]-[hour][minute][second]"),
        ),
        (
            17,
            format_description!("[year]-[month]-[day]-[hour][minute][second]"),
        ),
    ];
    formats.into_iter().any(|(length, format)| {
        value.get(..length).is_some_and(|stamp| {
            valid_suffix(&value[length..]) && PrimitiveDateTime::parse(stamp, format).is_ok()
        })
    })
}

fn archive_entry(entry: fs::DirEntry) -> std::io::Result<Option<PathBuf>> {
    let name = entry.file_name();
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid audit archive entry",
        )
    };
    let Some(name) = name.to_str() else {
        return Err(invalid());
    };
    if !name.starts_with(ARCHIVE_PREFIX) || !name.ends_with(ARCHIVE_SUFFIX) {
        return Ok(None);
    }
    if !archive_name(name) {
        return Err(invalid());
    }
    let kind = entry.file_type()?;
    if !kind.is_file() || kind.is_symlink() {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT, including junctions and other tags.
        if entry.metadata()?.file_attributes() & 0x400 != 0 {
            return Err(invalid());
        }
    }
    Ok(Some(entry.path()))
}

fn scan_archive_entries<T>(
    mut entries: impl Iterator<Item = std::io::Result<T>>,
    mut classify: impl FnMut(T) -> std::io::Result<Option<PathBuf>>,
) -> ArchiveInventory {
    let mut inventory = ArchiveInventory::default();
    for _ in 0..MAX_ARCHIVE_SCAN_ENTRIES {
        match entries.next() {
            None => {
                inventory
                    .paths
                    .sort_by(|a, b| b.file_name().cmp(&a.file_name()));
                return inventory;
            }
            Some(entry) => match entry.and_then(&mut classify) {
                Ok(Some(path)) => inventory.paths.push(path),
                Ok(None) => {}
                Err(_) => inventory.incomplete = true,
            },
        }
    }
    // One lookahead detects exactly-full complete inventories without opening
    // or classifying any entry outside the budget.
    inventory.incomplete |= entries.next().is_some();
    inventory
        .paths
        .sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    inventory
}

impl AuditLogger {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            lock: Arc::new(Mutex::new(())),
            cache: Arc::new(Mutex::new(None)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Cached log list in delivery order, if it has been built already.
    fn cached_events(&self) -> Option<Arc<Vec<AuditEvent>>> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Resets the cache: the next `list` re-reads the media.
    fn invalidate_cache(&self) {
        *self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    pub fn log_path(&self) -> PathBuf {
        self.dir.join(LOG_FILE)
    }

    /// Creates the log directory on disk if it does not exist yet.
    pub fn ensure_dir(&self) -> Result<(), AppError> {
        fs::create_dir_all(&self.dir)
            .map_err(|e| AppError::Audit(format!("не удалось создать каталог журнала: {e}")))
    }

    /// Appends an event. A logging failure must not crash the main
    /// operation (password reads matter more than the log) - only a
    /// warn in tracing.
    pub fn append(&self, mut event: AuditEvent) {
        let _guard = self.lock();
        if event.ts.is_empty() {
            event.ts = crate::services::laps::time::now_rfc3339_local();
        }
        if let Err(e) = self.append_inner(&event) {
            warn!(error = %e, "не удалось записать событие аудита");
        }
        // The media changed (rotation may already have happened on failure)
        // - the cache no longer reflects the log.
        self.invalidate_cache();
    }

    /// Event constructor with the current timestamp.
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
        // The file may exist but be empty (created by another process or left
        // after a crash) - we write the header in this case too.
        let needs_header = fresh || file.metadata().map(|m| m.len() == 0).unwrap_or(false);
        let line = Zeroizing::new(format_line(event));
        let sealed = secure::seal_text(&line)?;
        // Header + encrypted line + newline are built into one buffer
        // and written with a single write_all: the write is more atomic,
        // the whole block goes to the file at once.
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
        // No fsync per line: that is expensive for mass operations.
        // Data goes to the OS cache, and a normal shutdown calls flush().
        Ok(())
    }

    /// Flushes the log to disk on a normal app shutdown.
    pub fn flush(&self) {
        let _guard = self.lock();
        if let Ok(file) = OpenOptions::new().append(true).open(self.log_path()) {
            let _ = file.sync_all();
        }
    }

    /// If the current file outgrew the per-run limit - archive it with
    /// gzip and continue from a clean slate.
    fn rotate_if_needed(&self, path: &Path) -> Result<(), AppError> {
        let Ok(meta) = fs::metadata(path) else {
            return Ok(());
        };
        if meta.len() < MID_RUN_MAX_BYTES {
            return Ok(());
        }
        self.archive_current("перерос предел запуска")
    }

    /// Archiving the PREVIOUS run's log: called at app startup. The live
    /// `audit.log` is packed into `audit-<timestamp>.log.gz`, and the new
    /// run starts with an empty file - reading the current one is easy,
    /// and history does not bloat the on-disk text.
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
        // The set of media changed - the cache is invalid (even on an
        // archive failure: the file may already have been packed and removed).
        self.invalidate_cache();
    }

    /// Encrypts leftover plaintext log entries (the live `audit.log` and
    /// the retained gzip archives of past runs) with DPAPI (`KMENC1:`). Called at
    /// app startup BEFORE `archive_previous_run`, so the previous run's
    /// log does not go into the archive unencrypted. Idempotent: encrypted
    /// and service lines are untouched, and if there are no plaintext lines
    /// the file is not rewritten. A failure on one medium does not abort
    /// the migration of the others. Unselected archives are not rewritten.
    pub fn migrate_legacy_plaintext(&self) {
        let _guard = self.lock();
        let inventory = self.archives();
        if inventory.incomplete || inventory.paths.len() > MAX_ARCHIVES {
            warn!("Audit migration limited to discovered retained archives");
        }
        // Migration only visits the same retained history exposed by list.
        // Unselected files remain untouched; retention will remove stale ones
        // only after a fully enumerated inventory.
        for path in inventory.paths.into_iter().take(MAX_ARCHIVES) {
            if let Err(e) = self.migrate_file(&path) {
                warn!(error = %e, path = %path.display(), "миграция архива журнала не удалась");
            }
        }
        let live = self.log_path();
        if let Err(e) = self.migrate_file(&live) {
            warn!(error = %e, path = %live.display(), "миграция audit.log не удалась");
        }
    }

    /// Streams a medium (live file or gzip archive), encrypts all plaintext
    /// lines (non-empty, not comments, without the `KMENC1:` prefix) and
    /// atomically replaces the file via a temp file + rename in the same
    /// directory. Every written line ends with `\n`: a file without a final
    /// newline will get one. If no plaintext lines are found, the file is
    /// left untouched. On any failure (including a seal failure) the temp
    /// file is removed and the original is left untouched.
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

        let changed = match (|| -> Result<bool, AppError> {
            if is_archive {
                let file = File::create(&temp).map_err(|e| {
                    AppError::Audit(format!("не удалось создать временный файл: {e}"))
                })?;
                let mut encoder = GzEncoder::new(file, Compression::default());
                let changed = Self::write_migrated_lines(reader, &mut encoder)?;
                encoder.finish().map_err(|e| {
                    AppError::Audit(format!("не удалось завершить запись архива: {e}"))
                })?;
                Ok(changed)
            } else {
                let mut file = File::create(&temp).map_err(|e| {
                    AppError::Audit(format!("не удалось создать временный файл: {e}"))
                })?;
                let changed = Self::write_migrated_lines(reader, &mut file)?;
                file.sync_all().map_err(|e| {
                    AppError::Audit(format!("не удалось сбросить временный файл: {e}"))
                })?;
                Ok(changed)
            }
        })() {
            Ok(changed) => changed,
            Err(e) => {
                let _ = fs::remove_file(&temp);
                return Err(e);
            }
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

    /// Streams the medium's lines and writes them to `writer` one by one,
    /// encrypting plaintext lines; returns whether at least one line changed.
    fn write_migrated_lines<W: Write>(
        reader: Box<dyn BufRead>,
        writer: &mut W,
    ) -> Result<bool, AppError> {
        Self::write_migrated_lines_with(reader, writer, secure::seal_text)
    }

    /// Same as `write_migrated_lines`, but the encryptor is injected so a
    /// failing seal can be exercised in tests. If sealing fails, no plaintext
    /// is written: the whole migration aborts and the caller drops the temp file.
    fn write_migrated_lines_with<F, W>(
        reader: Box<dyn BufRead>,
        writer: &mut W,
        seal: F,
    ) -> Result<bool, AppError>
    where
        F: Fn(&str) -> Result<String, AppError>,
        W: Write,
    {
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
                let sealed = seal(trimmed).map_err(|e| {
                    AppError::Audit(format!("не удалось зашифровать строку журнала: {e}"))
                })?;
                changed |= sealed != trimmed;
                sealed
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

    /// Packs the current `audit.log` into a gzip archive with a timestamp
    /// and removes the source file; then applies the archive retention
    /// policy. Unlikely name clash (two rotations in one second): refined.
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

    /// Archive inventory sorted exactly as before, newest filename first.
    fn archives(&self) -> ArchiveInventory {
        match fs::read_dir(&self.dir) {
            Ok(entries) => scan_archive_entries(entries, archive_entry),
            // No log directory before the first event is an empty history.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ArchiveInventory::default()
            }
            Err(_) => ArchiveInventory {
                paths: Vec::new(),
                incomplete: true,
            },
        }
    }

    /// Retention is safe only when the complete directory was classified.
    fn prune_archives(&self) {
        let inventory = self.archives();
        if inventory.incomplete {
            warn!("Audit retention skipped: incomplete archive inventory");
            return;
        }
        for stale in inventory.paths.into_iter().skip(MAX_ARCHIVES) {
            if fs::remove_file(&stale).is_err() {
                warn!("Audit stale archive could not be removed");
            }
        }
    }

    /// Reads a log page (newest on top) ACROSS ALL MEDIA: the live file of
    /// the current run plus gzip archives of past runs. Pagination is
    /// continuous: offset/limit count over the combined list.
    ///
    /// A single run's log is small; archives are unpacked streaming,
    /// broken lines are skipped.
    /// Sources in "old generations -> new" order: archives from oldest to
    /// newest, then the live file of the current run. Within a file, lines
    /// are in write order.
    /// Newest first: after reversing the "old->new" sequence, a stable
    /// descending ts sort keeps, for identical timestamps, the order
    /// "written later - higher in the output".
    ///
    /// Walking the media is expensive (unpacking archives + DPAPI-decrypting
    /// every line), so the full sorted list is cached in memory: repeated
    /// pages and `total` are served from it. The cache is reset on any
    /// mutation of the media (`append`, rotation/archiving).
    pub fn list(&self, limit: u32, offset: u32) -> Result<AuditPage, AppError> {
        let _guard = self.lock();
        let limit = limit.clamp(1, 500) as usize;
        let offset = offset as usize;

        if let Some(events) = self.cached_events() {
            let total = events.len();
            let entries = events.iter().skip(offset).take(limit).cloned().collect();
            return Ok(AuditPage {
                entries,
                total,
                incomplete: false,
            });
        }

        let mut total = 0usize;
        let mut seq = 0usize;
        // The cache serves arbitrary pages and the full event count, so the
        // cold walk materializes the whole log, not just the top
        // `offset + limit` entries. The expensive part (DPAPI) is paid
        // anyway, and all subsequent pages are served from the cache.
        let mut events: Vec<KeptEvent> = Vec::new();
        let inventory = self.archives();
        let mut incomplete = inventory.incomplete;
        if incomplete {
            warn!("Audit archive inventory incomplete");
        }
        let mut sources = inventory.paths;
        if sources.len() > MAX_ARCHIVES {
            // Retention normally ensures this; do not silently include an
            // unbounded number of unexpected files and do not delete them.
            warn!(
                archives = sources.len(),
                "Audit archive count exceeds retention"
            );
            sources.truncate(MAX_ARCHIVES);
            incomplete = true;
        }
        sources.reverse();
        sources.push(self.log_path());
        let mut row = Vec::new();

        for (index, path) in sources.into_iter().enumerate() {
            let is_archive = path
                .file_name()
                .and_then(|name| name.to_str())
                .map(|name| name.ends_with(ARCHIVE_SUFFIX))
                .unwrap_or(false);
            let file = match File::open(&path) {
                Ok(file) => file,
                // The live log need not exist before the first audit event.
                Err(err) if !is_archive && err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    incomplete = true;
                    warn!(source = index + 1, "Audit source could not be opened");
                    continue;
                }
            };
            let mut reader: Box<dyn BufRead> = if is_archive {
                Box::new(BufReader::new(GzDecoder::new(file)))
            } else {
                Box::new(BufReader::new(file))
            };
            let mut remaining = MAX_AUDIT_SOURCE_BYTES;
            let mut skipped = 0usize;
            let mut oversized = 0usize;
            loop {
                match read_bounded_line(
                    reader.as_mut(),
                    &mut row,
                    MAX_AUDIT_RECORD_BYTES,
                    &mut remaining,
                ) {
                    Ok(AuditLine::Record) => {}
                    Ok(AuditLine::Oversized) => {
                        oversized += 1;
                        continue;
                    }
                    Ok(AuditLine::End) => break,
                    Ok(AuditLine::BudgetExhausted) => {
                        incomplete = true;
                        warn!(
                            source = index + 1,
                            "Audit source reached decoded byte limit"
                        );
                        break;
                    }
                    Err(_) => {
                        incomplete = true;
                        warn!(source = index + 1, "Audit source read failed");
                        break;
                    }
                }
                let Ok(line) = std::str::from_utf8(&row) else {
                    skipped += 1;
                    continue;
                };
                match parse_line(line) {
                    Some(event) => {
                        total += 1;
                        seq += 1;
                        events.push(KeptEvent {
                            ts: event.ts.clone(),
                            seq,
                            event,
                        });
                    }
                    None if !line.trim().is_empty() && !line.starts_with('#') => skipped += 1,
                    None => {}
                }
            }
            if skipped > 0 || oversized > 0 {
                incomplete = true;
                // Only counts and source ordinal; never raw record, paths or
                // decoder error text.
                warn!(
                    source = index + 1,
                    skipped, oversized, "Audit source contains unreadable rows"
                );
            }
        }

        events.sort_by(|a, b| b.ts.cmp(&a.ts).then(b.seq.cmp(&a.seq)));
        let events: Vec<AuditEvent> = events.into_iter().map(|e| e.event).collect();
        let entries = events.iter().skip(offset).take(limit).cloned().collect();
        // Cache complete history only. A partial read must be retried
        // on refresh so an operator can repair/restore media without restarting.
        if !incomplete {
            *self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(events));
        }
        Ok(AuditPage {
            entries,
            total,
            incomplete,
        })
    }
}

/// Operation subject for the log.
///
/// Integrated auth: domain and user of the current Windows session
/// (`USERDOMAIN\USERNAME@COMPUTERNAME`) - the same data the domain
/// controller sees in its logs, which lets events be correlated.
/// Explicit login: the account entered on the login screen.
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

/// On Windows USERDOMAIN/USERNAME are practically always set; the
/// fallback is the name from the process environment.
#[cfg(windows)]
fn current_user_fallback() -> String {
    env_or("USERNAME").unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests;

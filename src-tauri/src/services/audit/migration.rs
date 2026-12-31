//! Bounded, all-or-nothing migration of legacy plaintext audit rows.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::path::{Path, PathBuf};

use flate2::{read::MultiGzDecoder, write::GzEncoder, Compression};
use zeroize::Zeroizing;

use super::{
    archive,
    reader::{read_bounded_line, AuditLine},
    ARCHIVE_SUFFIX, MAX_AUDIT_RECORD_BYTES, MAX_AUDIT_SOURCE_BYTES,
};
use crate::{error::AppError, services::secure};

// A valid gzip of at most 20 MiB decoded data needs only small framing
// overhead. Give it an extra MiB without permitting unbounded input/output.
pub(super) const MAX_GZIP_MEDIA_BYTES: usize = MAX_AUDIT_SOURCE_BYTES + 1024 * 1024;
pub(super) const MAX_TEMP_ATTEMPTS: u32 = 32;

fn error(code: &'static str) -> AppError {
    AppError::Audit(code.into())
}

pub(super) fn temp_path(path: &Path, pid: u32, attempt: u32) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".migrate-{pid}-{attempt:02}.tmp"));
    path.with_file_name(name)
}

struct TempMigration {
    path: PathBuf,
    active: bool,
}

impl TempMigration {
    fn create(path: &Path) -> Result<(Self, File), AppError> {
        for attempt in 0..MAX_TEMP_ATTEMPTS {
            let temp = temp_path(path, std::process::id(), attempt);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                options.share_mode(0);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&temp) {
                Ok(file) => {
                    return Ok((
                        Self {
                            path: temp,
                            active: true,
                        },
                        file,
                    ))
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(error("AUDIT_MIGRATION_TEMP_CREATE_FAILED")),
            }
        }
        Err(error("AUDIT_MIGRATION_TEMP_COLLISION_LIMIT"))
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if self.active {
            match fs::remove_file(&self.path) {
                Ok(()) => self.active = false,
                Err(err) if err.kind() == io::ErrorKind::NotFound => self.active = false,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

impl Drop for TempMigration {
    fn drop(&mut self) {
        if self.cleanup().is_err() {
            tracing::warn!("Audit migration temporary file cleanup failed");
        }
    }
}

/// The caller publishes this output only after a complete successful read.
/// A row or source exceeding the display limits is never silently discarded.
pub(super) fn write_lines<F, W>(
    mut reader: impl BufRead,
    writer: &mut W,
    seal: F,
) -> Result<bool, AppError>
where
    F: Fn(&str) -> Result<String, AppError>,
    W: Write,
{
    let mut row = Zeroizing::new(Vec::new());
    let mut remaining_input = MAX_AUDIT_SOURCE_BYTES;
    let mut remaining_output = MAX_AUDIT_SOURCE_BYTES;
    let mut changed = false;
    loop {
        match read_bounded_line(
            &mut reader,
            &mut row,
            MAX_AUDIT_RECORD_BYTES,
            &mut remaining_input,
        ) {
            Ok(AuditLine::Record) => {}
            Ok(AuditLine::End) => return Ok(changed),
            Ok(AuditLine::Oversized) => return Err(error("AUDIT_MIGRATION_ROW_LIMIT")),
            Ok(AuditLine::BudgetExhausted) => return Err(error("AUDIT_MIGRATION_DECODED_LIMIT")),
            Err(_) => return Err(error("AUDIT_MIGRATION_READ_FAILED")),
        }
        let line = std::str::from_utf8(&row).map_err(|_| error("AUDIT_MIGRATION_INVALID_UTF8"))?;
        let trimmed = line.trim_end();
        let sealed = if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(secure::ENCRYPTED_PREFIX)
        {
            None
        } else {
            let sealed =
                Zeroizing::new(seal(trimmed).map_err(|_| error("AUDIT_MIGRATION_SEAL_FAILED"))?);
            changed |= sealed.as_str() != trimmed;
            Some(sealed)
        };
        let payload = sealed.as_ref().map_or(line, |value| value.as_str());
        if payload.len() > MAX_AUDIT_RECORD_BYTES {
            return Err(error("AUDIT_MIGRATION_OUTPUT_ROW_LIMIT"));
        }
        // Include the normalized LF, so the migrated medium is itself fully
        // readable under the same per-source budget as the original reader.
        let length = payload.len() + 1;
        if length > remaining_output {
            return Err(error("AUDIT_MIGRATION_OUTPUT_LIMIT"));
        }
        remaining_output -= length;
        writer
            .write_all(payload.as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .map_err(|_| error("AUDIT_MIGRATION_WRITE_FAILED"))?;
    }
}

#[cfg(windows)]
fn replace_verified(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    // Same-directory atomic replacement of the verified original; unlike
    // rotation, migration intentionally replaces this one existing name.
    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|_| io::Error::other("Audit migration replacement failed"))
}

#[cfg(not(windows))]
fn replace_verified(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

pub(super) fn migrate_file<F>(path: &Path, seal: F) -> Result<(), AppError>
where
    F: Fn(&str) -> Result<String, AppError>,
{
    let mut source = match archive::open_source(path, false) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(error("AUDIT_MIGRATION_SOURCE_OPEN_FAILED")),
    };
    let before =
        archive::snapshot(&source).map_err(|_| error("AUDIT_MIGRATION_SOURCE_METADATA_FAILED"))?;
    let gzip = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(ARCHIVE_SUFFIX));
    let media_limit = if gzip {
        MAX_GZIP_MEDIA_BYTES
    } else {
        MAX_AUDIT_SOURCE_BYTES
    } as u64;
    if before.length > media_limit {
        return Err(error("AUDIT_MIGRATION_MEDIA_LIMIT"));
    }
    let (mut temp, output) = TempMigration::create(path)?;
    let (output, changed) = if gzip {
        // Decode all gzip members, not just the first one; trailing garbage
        // or an invalid member aborts rather than dropping part of history.
        let reader = BufReader::new(MultiGzDecoder::new((&mut source).take(media_limit + 1)));
        let mut encoder = GzEncoder::new(output, Compression::default());
        let changed = write_lines(reader, &mut encoder, &seal)?;
        let output = encoder
            .finish()
            .map_err(|_| error("AUDIT_MIGRATION_GZIP_FINISH_FAILED"))?;
        (output, changed)
    } else {
        let reader = BufReader::new((&mut source).take(media_limit + 1));
        let mut output = output;
        let changed = write_lines(reader, &mut output, &seal)?;
        (output, changed)
    };
    if source
        .stream_position()
        .map_err(|_| error("AUDIT_MIGRATION_SOURCE_RECHECK_FAILED"))?
        != before.length
        || archive::snapshot(&source).map_err(|_| error("AUDIT_MIGRATION_SOURCE_RECHECK_FAILED"))?
            != before
    {
        return Err(error("AUDIT_MIGRATION_SOURCE_CHANGED"));
    }
    if !changed {
        drop(output);
        temp.cleanup()
            .map_err(|_| error("AUDIT_MIGRATION_TEMP_CLEANUP_FAILED"))?;
        return Ok(());
    }
    if output
        .metadata()
        .map_err(|_| error("AUDIT_MIGRATION_TEMP_METADATA_FAILED"))?
        .len()
        > media_limit
    {
        return Err(error("AUDIT_MIGRATION_OUTPUT_MEDIA_LIMIT"));
    }
    output
        .sync_all()
        .map_err(|_| error("AUDIT_MIGRATION_TEMP_SYNC_FAILED"))?;
    drop(output);
    let current = archive::open_source(path, false)
        .map_err(|_| error("AUDIT_MIGRATION_SOURCE_RECHECK_FAILED"))?;
    if archive::snapshot(&current).map_err(|_| error("AUDIT_MIGRATION_SOURCE_RECHECK_FAILED"))?
        != before
        || archive::snapshot(&source).map_err(|_| error("AUDIT_MIGRATION_SOURCE_RECHECK_FAILED"))?
            != before
    {
        return Err(error("AUDIT_MIGRATION_SOURCE_CHANGED"));
    }
    // The logger lock serializes app-owned writes. A same-account external
    // pathname race after closing the two handles is not a security boundary.
    drop(current);
    drop(source);
    replace_verified(&temp.path, path).map_err(|_| error("AUDIT_MIGRATION_REPLACE_FAILED"))?;
    temp.active = false;
    #[cfg(unix)]
    if path
        .parent()
        .and_then(|dir| File::open(dir).ok())
        .is_none_or(|dir| dir.sync_all().is_err())
    {
        // The atomic replacement already succeeded; the content was synced
        // before publication. Report the durability limitation, not failure.
        tracing::warn!("Audit migration directory sync unavailable");
    }
    Ok(())
}

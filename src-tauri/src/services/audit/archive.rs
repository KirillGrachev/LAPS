//! Complete, no-clobber publication of a rotated audit file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use flate2::{write::GzEncoder, Compression};

use super::{ARCHIVE_PREFIX, ARCHIVE_SUFFIX};
use crate::error::AppError;

pub(super) const MAX_ARCHIVE_NAME_ATTEMPTS: u32 = 32;
const MAX_TEMP_ATTEMPTS: u32 = 32;

fn archive_error(code: &'static str) -> AppError {
    AppError::Audit(code.into())
}

/// The ordinary and historical PID names stay unchanged. Further collisions
/// get a fixed-width sequence suffix, accepted by the shared archive allowlist.
pub(super) fn candidate_path(dir: &Path, stamp: &str, pid: u32, attempt: u32) -> PathBuf {
    let name = match attempt {
        0 => format!("{ARCHIVE_PREFIX}{stamp}{ARCHIVE_SUFFIX}"),
        1 => format!("{ARCHIVE_PREFIX}{stamp}-{pid}{ARCHIVE_SUFFIX}"),
        _ => format!("{ARCHIVE_PREFIX}{stamp}-{pid}-{attempt:02}{ARCHIVE_SUFFIX}"),
    };
    dir.join(name)
}

struct TempArchive {
    path: PathBuf,
    active: bool,
}

impl TempArchive {
    fn create(dir: &Path, pid: u32) -> Result<(Self, File), AppError> {
        for attempt in 0..MAX_TEMP_ATTEMPTS {
            // Never matches the visible archive allowlist.
            let path = dir.join(format!(".audit-archive-{pid}-{attempt:02}.tmp"));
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
            match options.open(&path) {
                Ok(file) => return Ok((Self { path, active: true }, file)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(archive_error("ARCHIVE_TEMP_CREATE_FAILED")),
            }
        }
        Err(archive_error("ARCHIVE_TEMP_COLLISION_LIMIT"))
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        match fs::remove_file(&self.path) {
            Ok(()) => self.active = false,
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.active = false,
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

impl Drop for TempArchive {
    fn drop(&mut self) {
        if self.cleanup().is_err() {
            tracing::warn!("Audit archive temporary file cleanup failed");
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct SourceSnapshot {
    pub(super) length: u64,
    modified: SystemTime,
    identity: (u64, u64),
}

pub(super) fn open_source(path: &Path, delete_access: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Foundation::GENERIC_READ;
        use windows::Win32::Storage::FileSystem::{
            DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        if delete_access {
            options.access_mode(GENERIC_READ.0 | DELETE.0);
        }
        // Serialize with the logger and refuse concurrent new writes/deletes
        // while the snapshot is open. Do not follow a final-component reparse.
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .share_mode(FILE_SHARE_READ.0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(windows))]
    let _ = delete_access;
    options.open(path)
}

pub(super) fn snapshot(file: &File) -> io::Result<SourceSnapshot> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Not a regular audit source",
        ));
    }
    #[cfg(windows)]
    let identity = {
        use std::os::windows::{fs::MetadataExt, io::AsRawHandle};
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Audit source reparse point",
            ));
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .map_err(|_| io::Error::other("Audit source identity unavailable"))?;
        if info.nNumberOfLinks != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Audit source hard link",
            ));
        }
        (
            u64::from(info.dwVolumeSerialNumber),
            (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        )
    };
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Audit source hard link",
            ));
        }
        (metadata.dev(), metadata.ino())
    };
    #[cfg(not(any(windows, unix)))]
    let identity = (0, 0);
    Ok(SourceSnapshot {
        length: metadata.len(),
        modified: metadata.modified()?,
        identity,
    })
}

pub(super) fn encode(source: &mut File, output: File) -> io::Result<(File, u64)> {
    let mut encoder = GzEncoder::new(output, Compression::default());
    let copied = io::copy(&mut BufReader::new(source), &mut encoder)?;
    Ok((encoder.finish()?, copied))
}

#[cfg(windows)]
pub(super) fn publish_noclobber(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{HRESULT, PCWSTR};
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};

    // Both names are in the same directory. No COPY_ALLOWED or
    // REPLACE_EXISTING: a collision cannot truncate an existing archive.
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|error| {
        if [ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS]
            .into_iter()
            .any(|code| error.code() == HRESULT::from_win32(code.0))
        {
            io::Error::from(io::ErrorKind::AlreadyExists)
        } else {
            io::Error::other("Audit archive publication failed")
        }
    })
}

#[cfg(not(windows))]
pub(super) fn publish_noclobber(from: &Path, to: &Path) -> io::Result<()> {
    // Same-directory hard link publishes a completed file atomically and
    // never replaces a destination. The temporary link is then removed.
    fs::hard_link(from, to)
}

fn publish(dir: &Path, temp: &mut TempArchive, stamp: &str, pid: u32) -> Result<PathBuf, AppError> {
    for attempt in 0..MAX_ARCHIVE_NAME_ATTEMPTS {
        let target = candidate_path(dir, stamp, pid, attempt);
        // Existing directories/reparse paths also count as occupied names.
        // The publish operation itself still enforces no-clobber atomically.
        match fs::symlink_metadata(&target) {
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(archive_error("ARCHIVE_TARGET_CHECK_FAILED")),
        }
        match publish_noclobber(&temp.path, &target) {
            Ok(()) => {
                #[cfg(windows)]
                {
                    // MoveFileEx moved the temp name. Never unlink a new file
                    // that someone might create at that old temp pathname.
                    temp.active = false;
                }
                #[cfg(not(windows))]
                {
                    // The archive link must be durable before the live source
                    // can be removed. The temp may safely survive a crash.
                    File::open(dir)
                        .and_then(|directory| directory.sync_all())
                        .map_err(|_| archive_error("ARCHIVE_DIRECTORY_SYNC_FAILED"))?;
                    temp.cleanup()
                        .map_err(|_| archive_error("ARCHIVE_TEMP_CLEANUP_FAILED"))?;
                }
                return Ok(target);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(archive_error("ARCHIVE_PUBLISH_FAILED")),
        }
    }
    Err(archive_error("ARCHIVE_TARGET_COLLISION_LIMIT"))
}

#[cfg(windows)]
fn remove_verified_source(source: File, _: &Path, _: &SourceSnapshot) -> Result<(), AppError> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };
    // Delete the exact pinned file, rather than reopening a pathname after
    // releasing the handle. DELETE access was acquired without delete sharing.
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        SetFileInformationByHandle(
            HANDLE(source.as_raw_handle()),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(|_| archive_error("ARCHIVE_SOURCE_REMOVE_FAILED"))?;
    drop(source);
    Ok(())
}

#[cfg(not(windows))]
fn remove_verified_source(
    source: File,
    path: &Path,
    before: &SourceSnapshot,
) -> Result<(), AppError> {
    // Verify that the path still points to the same opened source. The logger
    // serializes app-owned mutations; an external pathname race is not a
    // security boundary on Unix development builds.
    let current =
        open_source(path, false).map_err(|_| archive_error("ARCHIVE_SOURCE_RECHECK_FAILED"))?;
    if snapshot(&current).map_err(|_| archive_error("ARCHIVE_SOURCE_RECHECK_FAILED"))? != *before {
        return Err(archive_error("ARCHIVE_SOURCE_CHANGED"));
    }
    fs::remove_file(path).map_err(|_| archive_error("ARCHIVE_SOURCE_REMOVE_FAILED"))?;
    drop(current);
    drop(source);
    Ok(())
}

/// Caller holds the logger lock. A failed operation never removes the live
/// file; the completed archive may remain if source deletion fails, which is
/// intentionally safer than losing audit records.
pub(super) fn write_current(
    dir: &Path,
    source_path: &Path,
    stamp: &str,
    pid: u32,
    encode_with: impl FnOnce(&mut File, File) -> io::Result<(File, u64)>,
) -> Result<(), AppError> {
    let mut source =
        open_source(source_path, true).map_err(|_| archive_error("ARCHIVE_SOURCE_OPEN_FAILED"))?;
    let before = snapshot(&source).map_err(|_| archive_error("ARCHIVE_SOURCE_METADATA_FAILED"))?;
    let (mut temp, output) = TempArchive::create(dir, pid)?;
    let (output, copied) =
        encode_with(&mut source, output).map_err(|_| archive_error("ARCHIVE_ENCODE_FAILED"))?;
    if copied != before.length
        || snapshot(&source).map_err(|_| archive_error("ARCHIVE_SOURCE_METADATA_FAILED"))? != before
    {
        return Err(archive_error("ARCHIVE_SOURCE_CHANGED"));
    }
    output
        .sync_all()
        .map_err(|_| archive_error("ARCHIVE_TEMP_SYNC_FAILED"))?;
    let completed = snapshot(&output).map_err(|_| archive_error("ARCHIVE_TEMP_METADATA_FAILED"))?;
    drop(output);
    let target = publish(dir, &mut temp, stamp, pid)?;
    // Verify the visible archive is the exact completed temporary file, and
    // keep the Windows archive handle pinned until source removal succeeds.
    let published = open_source(&target, false)
        .map_err(|_| archive_error("ARCHIVE_PUBLISHED_RECHECK_FAILED"))?;
    let visible =
        snapshot(&published).map_err(|_| archive_error("ARCHIVE_PUBLISHED_RECHECK_FAILED"))?;
    if visible.identity != completed.identity || visible.length != completed.length {
        return Err(archive_error("ARCHIVE_PUBLISHED_MISMATCH"));
    }
    if snapshot(&source).map_err(|_| archive_error("ARCHIVE_SOURCE_RECHECK_FAILED"))? != before {
        return Err(archive_error("ARCHIVE_SOURCE_CHANGED"));
    }
    remove_verified_source(source, source_path, &before)?;
    drop(published);
    Ok(())
}

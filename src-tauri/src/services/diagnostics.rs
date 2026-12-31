//! Bounded local diagnostic export. Files remain in their on-disk format.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_ENTRIES: usize = 4096;
const MAX_LOGS: usize = 48;
const MAX_FILE: u64 = 20 * 1024 * 1024;
const MAX_TOTAL: u64 = 256 * 1024 * 1024;
const MAX_TARGET_ATTEMPTS: u32 = 32;
const CONFIG_MAGIC: &[u8] = b"KMLAPS1";
const LEGACY_MAGIC: &[u8] = b"KMENC1:";
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub(crate) struct ExportPermit;

impl ExportPermit {
    pub(crate) fn acquire() -> Option<Self> {
        ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for ExportPermit {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

#[derive(Default)]
struct Report {
    copied: usize,
    unavailable: usize,
    oversized: usize,
    changed: usize,
    unsafe_entry: usize,
    unknown_config: usize,
    entry_limit: bool,
    selection_limit: bool,
    total_limit: bool,
}

impl Report {
    fn incomplete(&self) -> bool {
        self.unavailable + self.oversized + self.changed + self.unsafe_entry + self.unknown_config
            != 0
            || self.entry_limit
            || self.selection_limit
            || self.total_limit
    }

    fn summary(&self) -> String {
        format!(
            "status={}\ncopied={}\nunavailable={}\noversized={}\nchanged_or_partial={}\nrejected_entry={}\nunknown_config={}\nentry_limit={}\nselection_limit={}\ntotal_limit={}\n",
            if self.incomplete() { "incomplete" } else { "complete_within_selected_files" },
            self.copied, self.unavailable, self.oversized, self.changed, self.unsafe_entry,
            self.unknown_config, self.entry_limit, self.selection_limit, self.total_limit,
        )
    }
}

fn date(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, byte)| {
            if i == 4 || i == 7 {
                *byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
}

fn archive_stamp(value: &str) -> bool {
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

fn approved_log(name: &str) -> bool {
    name == "app.log"
        || name == "audit.log"
        || name.strip_prefix("app.log.").is_some_and(date)
        || name
            .strip_prefix("audit-")
            .and_then(|s| s.strip_suffix(".log.gz"))
            .is_some_and(archive_stamp)
}

fn unsafe_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "diagnostic path rejected")
}

struct Directory {
    handle: File,
    path: PathBuf,
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    fn final_path(file: &File) -> io::Result<PathBuf> {
        let mut path = vec![0u16; 32768];
        let length = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(file.as_raw_handle()),
                &mut path,
                FILE_NAME_NORMALIZED,
            )
        } as usize;
        if length == 0 || length >= path.len() {
            return Err(unsafe_path());
        }
        Ok(PathBuf::from(OsString::from_wide(&path[..length])))
    }

    pub(super) fn verify(file: &File, expected: &Path, directory: bool) -> io::Result<()> {
        let md = file.metadata()?;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
            || (directory && !md.is_dir())
            || (!directory && !md.is_file())
            || final_path(file)? != expected
        {
            return Err(unsafe_path());
        }
        if !directory {
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
                .map_err(|_| unsafe_path())?;
            if info.nNumberOfLinks != 1 {
                return Err(unsafe_path());
            }
        }
        Ok(())
    }

    fn open_dir(path: PathBuf) -> io::Result<Directory> {
        let handle = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .open(&path)?;
        verify(&handle, &path, true)?;
        Ok(Directory { handle, path })
    }

    impl Directory {
        pub(super) fn root(path: &Path) -> io::Result<Self> {
            open_dir(fs::canonicalize(path)?)
        }
        pub(super) fn child(&self, name: &str) -> io::Result<Self> {
            verify(&self.handle, &self.path, true)?;
            open_dir(self.path.join(name))
        }
        pub(super) fn create_child(&self, name: &str) -> io::Result<Self> {
            verify(&self.handle, &self.path, true)?;
            fs::create_dir(self.path.join(name))?;
            self.child(name)
        }
        pub(super) fn entries(&self) -> io::Result<fs::ReadDir> {
            verify(&self.handle, &self.path, true)?;
            fs::read_dir(&self.path)
        }
        pub(super) fn open_file(&self, name: &str) -> io::Result<File> {
            verify(&self.handle, &self.path, true)?;
            let path = self.path.join(name);
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
                .open(&path)?;
            verify(&file, &path, false)?;
            Ok(file)
        }
        pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
            verify(&self.handle, &self.path, true)?;
            let path = self.path.join(name);
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .share_mode(0)
                .open(&path)?;
            verify(&file, &path, false)?;
            Ok(file)
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    fn name(value: &str) -> io::Result<CString> {
        CString::new(value).map_err(|_| unsafe_path())
    }

    fn open_at(parent: &File, name: &str, flags: i32) -> io::Result<File> {
        let name = self::name(name)?;
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    impl Directory {
        pub(super) fn root(path: &Path) -> io::Result<Self> {
            let path = fs::canonicalize(path)?;
            let handle = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)?;
            Ok(Self { handle, path })
        }
        pub(super) fn child(&self, name: &str) -> io::Result<Self> {
            let handle = open_at(&self.handle, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            Ok(Self {
                handle,
                path: self.path.join(name),
            })
        }
        pub(super) fn create_child(&self, name: &str) -> io::Result<Self> {
            let component = self::name(name)?;
            if unsafe { libc::mkdirat(self.handle.as_raw_fd(), component.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
            self.child(name)
        }
        pub(super) fn entries(&self) -> io::Result<fs::ReadDir> {
            #[cfg(target_os = "linux")]
            let path = PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()));
            #[cfg(not(target_os = "linux"))]
            let path = self.path.clone();
            fs::read_dir(path)
        }
        pub(super) fn open_file(&self, name: &str) -> io::Result<File> {
            let file = open_at(&self.handle, name, libc::O_RDONLY)?;
            let md = file.metadata()?;
            if !md.is_file() || md.nlink() != 1 {
                return Err(unsafe_path());
            }
            Ok(file)
        }
        pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
            open_at(
                &self.handle,
                name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            )
        }
    }
}

fn new_target(root: &Directory, stamp: &str) -> io::Result<Directory> {
    for suffix in 0..MAX_TARGET_ATTEMPTS {
        let name = if suffix == 0 {
            format!("diagnostics-{stamp}")
        } else {
            format!("diagnostics-{stamp}-{suffix}")
        };
        match root.create_child(&name) {
            Ok(dir) => return Ok(dir),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "diagnostic directory collision",
    ))
}

fn copy_snapshot(
    input: &mut impl Read,
    output: &mut impl Write,
    expected: u64,
) -> io::Result<bool> {
    let actual = io::copy(&mut (&mut *input).take(expected), output)?;
    output.flush()?;
    let mut extra = [0];
    Ok(actual == expected && input.read(&mut extra)? == 0)
}

fn export_file(
    source: &Directory,
    target: &Directory,
    name: &str,
    config: bool,
    remaining: &mut u64,
    report: &mut Report,
) {
    let mut input = match source.open_file(name) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound && config => return,
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            report.unsafe_entry += 1;
            return;
        }
        Err(_) => {
            report.unavailable += 1;
            return;
        }
    };
    let Ok(md) = input.metadata() else {
        report.unavailable += 1;
        return;
    };
    let size = md.len();
    if size > MAX_FILE {
        report.oversized += 1;
        return;
    }
    if size > *remaining {
        report.total_limit = true;
        return;
    }
    // Charge attempts, even if a later read/write fails, to bound total I/O.
    *remaining -= size;
    let mut prefix = [0u8; 7];
    let prefix_len = if config {
        if size < prefix.len() as u64
            || input.read_exact(&mut prefix).is_err()
            || (prefix.as_slice() != CONFIG_MAGIC && prefix.as_slice() != LEGACY_MAGIC)
        {
            report.unknown_config += 1;
            return;
        }
        prefix.len()
    } else {
        0
    };
    let Ok(mut output) = target.create_file(name) else {
        report.unavailable += 1;
        return;
    };
    let copied = (|| -> io::Result<bool> {
        output.write_all(&prefix[..prefix_len])?;
        copy_snapshot(&mut input, &mut output, size - prefix_len as u64)
    })();
    if matches!(copied, Ok(true)) {
        report.copied += 1;
    } else {
        report.changed += 1;
    }
}

pub(crate) fn collect(root: &Path, stamp: &str) -> io::Result<PathBuf> {
    let original_root = root;
    let root = Directory::root(root)?;
    let target = new_target(&root, stamp)?;
    let mut report = Report::default();
    let mut remaining = MAX_TOTAL;
    for name in ["config.json", "window.json"] {
        export_file(&root, &target, name, true, &mut remaining, &mut report);
    }
    match root.child("logs") {
        Ok(logs) => match logs.entries() {
            Ok(entries) => {
                let mut selected = Vec::new();
                for (index, entry) in entries.take(MAX_ENTRIES + 1).enumerate() {
                    if index == MAX_ENTRIES {
                        report.entry_limit = true;
                        break;
                    }
                    let Ok(entry) = entry else {
                        report.unavailable += 1;
                        continue;
                    };
                    let Ok(name) = entry.file_name().into_string() else {
                        continue;
                    };
                    if approved_log(&name) {
                        selected.push(name);
                    }
                }
                // Current logs first; newest name-stamped archives thereafter.
                selected.sort_unstable_by(|a, b| {
                    let current = |s: &str| s == "app.log" || s == "audit.log";
                    current(b).cmp(&current(a)).then_with(|| b.cmp(a))
                });
                report.selection_limit = selected.len() > MAX_LOGS;
                for name in selected.into_iter().take(MAX_LOGS) {
                    export_file(&logs, &target, &name, false, &mut remaining, &mut report);
                }
            }
            Err(_) => report.unavailable += 1,
        },
        Err(_) => report.unavailable += 1,
    }
    let summary = report.summary();
    target
        .create_file("errors.txt")?
        .write_all(summary.as_bytes())?;
    target.create_file("environment.txt")?.write_all(format!(
        "KMAruda LAPS {}\nOS: {}\nARCH: {}\n{}\nReview before sharing: selected files may contain sensitive local or legacy log data. Key files are not selected. Files are copied in their existing format.\nLimits: {MAX_ENTRIES} directory entries, {MAX_LOGS} logs, {MAX_FILE} bytes per file, {MAX_TOTAL} bytes total.\n",
        env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH, summary,
    ).as_bytes())?;
    Ok(original_root.join(target.path.file_name().ok_or_else(unsafe_path)?))
}
#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let root = std::env::temp_dir();
            for i in 0..100 {
                let path = root.join(format!("laps-diagnostics-test-{}-{i}", std::process::id()));
                if fs::create_dir(&path).is_ok() {
                    return Self(path);
                }
            }
            panic!("temporary directory unavailable");
        }
        fn logs(&self) -> PathBuf {
            let logs = self.0.join("logs");
            fs::create_dir(&logs).unwrap();
            logs
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn approved_names_are_exact_and_ascii() {
        for name in [
            "app.log",
            "app.log.2026-12-31",
            "audit.log",
            "audit-2026-12-31-123456.log.gz",
            "audit-2026-12-31-123456-82.log.gz",
            "audit-20261231-123456.log.gz",
            "audit-20261231-123456-82.log.gz",
            "audit-20240229-000000.log.gz",
            "audit-unknown.log.gz",
            "audit-unknown-82.log.gz",
        ] {
            assert!(approved_log(name), "{name}");
        }
        for name in [
            "key.bin",
            "audit-private.log.gz",
            "app.log.bak",
            "audit-2026-12-31-123456-С.log.gz",
            "app.log.2026-12-31:stream",
            "../audit.log",
            "audit-2026-12-31-123456-.log.gz",
            "audit-20261231-123456-.log.gz",
            "audit-20261231-123456-notes.log.gz",
            "audit-20261231-123456-12345678901.log.gz",
            "audit-20261231-123456.log.gz.bak",
            "audit-20261231-12345.log.gz",
            "audit-20260229-123456.log.gz",
            "audit-2026-12-31-246000.log.gz",
            "audit-20269931-123456.log.gz",
        ] {
            assert!(!approved_log(name), "{name}");
        }
    }

    #[test]
    fn copies_known_bytes_and_never_reuses_existing_output() {
        let fixture = Temp::new();
        let logs = fixture.logs();
        fs::write(fixture.0.join("config.json"), b"KMLAPS1synthetic").unwrap();
        fs::write(fixture.0.join("window.json"), b"KMENC1:synthetic").unwrap();
        fs::write(logs.join("audit.log"), b"synthetic legacy log").unwrap();
        fs::write(logs.join("key.bin"), b"not for diagnostics").unwrap();
        let existing = fixture.0.join("diagnostics-fixed");
        fs::create_dir(&existing).unwrap();
        fs::write(existing.join("audit.log"), b"old").unwrap();
        let result = collect(&fixture.0, "fixed").unwrap();
        assert_ne!(result, existing);
        assert_eq!(
            fs::read(result.join("config.json")).unwrap(),
            b"KMLAPS1synthetic"
        );
        assert_eq!(
            fs::read(result.join("window.json")).unwrap(),
            b"KMENC1:synthetic"
        );
        assert_eq!(
            fs::read(result.join("audit.log")).unwrap(),
            b"synthetic legacy log"
        );
        assert_eq!(fs::read(existing.join("audit.log")).unwrap(), b"old");
        assert!(!result.join("key.bin").exists());
        assert!(fs::read_to_string(result.join("environment.txt"))
            .unwrap()
            .contains("Review before sharing"));
    }

    #[test]
    fn copies_both_archive_name_formats_without_selecting_similar_files() {
        let fixture = Temp::new();
        let logs = fixture.logs();
        let allowed = [
            "audit-20261231-123456.log.gz",
            "audit-20261231-123456-82.log.gz",
            "audit-2026-12-31-123456.log.gz",
            "audit-2026-12-31-123456-82.log.gz",
        ];
        let rejected = [
            "audit-20261231-123456-notes.log.gz",
            "audit-20261231-123456.log.gz.bak",
            "audit-20269931-123456.log.gz",
        ];
        for name in allowed.into_iter().chain(rejected) {
            fs::write(logs.join(name), name.as_bytes()).unwrap();
        }
        let result = collect(&fixture.0, "legacy-names").unwrap();
        for name in allowed {
            assert_eq!(fs::read(result.join(name)).unwrap(), name.as_bytes());
        }
        for name in rejected {
            assert!(!result.join(name).exists());
        }
    }

    #[test]
    fn excludes_plaintext_config_and_hardlinks_and_oversized_files() {
        let fixture = Temp::new();
        let logs = fixture.logs();
        fs::write(
            fixture.0.join("config.json"),
            b"plain synthetic private config",
        )
        .unwrap();
        let outside = fixture.0.join("unapproved.txt");
        fs::write(&outside, b"unapproved content").unwrap();
        fs::hard_link(&outside, logs.join("audit.log")).unwrap();
        let large = File::create(logs.join("app.log")).unwrap();
        large.set_len(MAX_FILE + 1).unwrap();
        drop(large);
        let result = collect(&fixture.0, "limits").unwrap();
        for name in ["config.json", "audit.log", "app.log"] {
            assert!(!result.join(name).exists());
        }
        let summary = fs::read_to_string(result.join("errors.txt")).unwrap();
        assert!(summary.contains("status=incomplete"));
        assert!(summary.contains("unknown_config=1"));
        assert!(summary.contains("rejected_entry=1"));
        assert!(summary.contains("oversized=1"));
        assert!(!summary.contains("unapproved"));
        assert!(!summary.contains(&fixture.0.to_string_lossy().to_string()));
    }

    #[test]
    fn selection_is_bounded_and_current_log_takes_priority() {
        let fixture = Temp::new();
        let logs = fixture.logs();
        for i in 0..MAX_LOGS + 2 {
            fs::write(logs.join(format!("audit-2026-12-31-{:06}.log.gz", i)), b"s").unwrap();
        }
        fs::write(logs.join("audit.log"), b"current").unwrap();
        let result = collect(&fixture.0, "selection").unwrap();
        assert!(result.join("audit.log").exists());
        assert!(fs::read_to_string(result.join("errors.txt"))
            .unwrap()
            .contains("selection_limit=true"));
        assert_eq!(fs::read_dir(&result).unwrap().count(), MAX_LOGS + 2);
    }

    #[test]
    fn budget_charges_attempts_and_permit_releases() {
        let permit = ExportPermit::acquire().unwrap();
        assert!(ExportPermit::acquire().is_none());
        drop(permit);
        assert!(ExportPermit::acquire().is_some());
        let fixture = Temp::new();
        let logs = fixture.logs();
        fs::write(logs.join("audit.log"), b"1234").unwrap();
        let root = Directory::root(&fixture.0).unwrap();
        let logs = root.child("logs").unwrap();
        let target = new_target(&root, "budget").unwrap();
        let mut budget = 3;
        let mut report = Report::default();
        export_file(&logs, &target, "audit.log", false, &mut budget, &mut report);
        assert!(report.total_limit);
        assert!(!target.path.join("audit.log").exists());
    }

    #[test]
    fn bounded_snapshot_detects_growth_and_shrinkage() {
        let mut output = Vec::new();
        let mut growing = io::Cursor::new(b"123456");
        assert!(!copy_snapshot(&mut growing, &mut output, 3).unwrap());
        assert_eq!(output, b"123");
        output.clear();
        let mut shrinking = io::Cursor::new(b"12");
        assert!(!copy_snapshot(&mut shrinking, &mut output, 3).unwrap());
        assert_eq!(output, b"12");
    }

    #[cfg(windows)]
    #[test]
    fn rejects_opened_handle_mismatch() {
        let fixture = Temp::new();
        let root = Directory::root(&fixture.0).unwrap();
        let file = root.create_file("actual").unwrap();
        // A known mismatched opened handle is rejected before use.
        assert!(platform::verify(&file, &root.path.join("other"), false).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn refuses_windows_reparse_points_when_permitted() {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        let fixture = Temp::new();
        let outside = Temp::new();
        fs::write(outside.0.join("audit.log"), b"not local").unwrap();
        match symlink_dir(&outside.0, fixture.0.join("logs")) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(1314) => {
                eprintln!("Windows reparse test unavailable: unprivileged symlink creation denied");
                return;
            }
            Err(error) => panic!("temporary directory symlink failed: {error}"),
        }
        let first = collect(&fixture.0, "link-dir").unwrap();
        assert!(!first.join("audit.log").exists());
        fs::remove_dir(fixture.0.join("logs")).unwrap();
        let logs = fixture.logs();
        symlink_file(outside.0.join("audit.log"), logs.join("audit.log")).unwrap();
        let second = collect(&fixture.0, "link-file").unwrap();
        assert!(!second.join("audit.log").exists());
        symlink_dir(&outside.0, fixture.0.join("diagnostics-existing")).unwrap();
        let third = collect(&fixture.0, "existing").unwrap();
        assert_ne!(third, fixture.0.join("diagnostics-existing"));
        assert!(!outside.0.join("environment.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_linked_directories_and_files() {
        use std::os::unix::fs::symlink;
        let fixture = Temp::new();
        let outside = Temp::new();
        fs::write(outside.0.join("audit.log"), b"not local").unwrap();
        symlink(&outside.0, fixture.0.join("logs")).unwrap();
        let first = collect(&fixture.0, "link-dir").unwrap();
        assert!(!first.join("audit.log").exists());
        fs::remove_file(fixture.0.join("logs")).unwrap();
        let logs = fixture.logs();
        symlink(outside.0.join("audit.log"), logs.join("audit.log")).unwrap();
        let second = collect(&fixture.0, "link-file").unwrap();
        assert!(!second.join("audit.log").exists());
        symlink(&outside.0, fixture.0.join("diagnostics-existing")).unwrap();
        let third = collect(&fixture.0, "existing").unwrap();
        assert_ne!(third, fixture.0.join("diagnostics-existing"));
        assert!(!outside.0.join("environment.txt").exists());
    }
}

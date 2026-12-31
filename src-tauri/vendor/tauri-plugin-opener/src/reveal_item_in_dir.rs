// Copyright 2019-2023 Tauri Programme within The Commons Conservancy
// SPDX-License-Identifier: Apache-2.0
// SPDX-License-Identifier: MIT

use std::path::{Path, PathBuf};

/// Reveal a path in the system's default explorer.
///
/// ## Platform-specific:
///
/// - **Android / iOS:** Unsupported.
pub fn reveal_item_in_dir<P: AsRef<Path>>(path: P) -> crate::Result<()> {
    let _path = canonicalize(path.as_ref())?;

    #[cfg(any(
        windows,
        target_os = "macos",
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    return imp::reveal_items_in_dir(&[_path]);

    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    Err(crate::Error::UnsupportedPlatform)
}

/// Reveal multiple paths in the system's default explorer.
///
/// ## Platform-specific:
///
/// - **Android / iOS:** Unsupported.
pub fn reveal_items_in_dir<I, P>(paths: I) -> crate::Result<()>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let mut canonicalized = vec![];

    for path in paths {
        let path = canonicalize(path.as_ref())?;
        canonicalized.push(path);
    }

    #[cfg(any(
        windows,
        target_os = "macos",
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    return imp::reveal_items_in_dir(&canonicalized);

    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    Err(crate::Error::UnsupportedPlatform)
}

fn canonicalize(path: &Path) -> crate::Result<PathBuf> {
    #[cfg(windows)]
    let path = crate::windows_shell_path::absolute_and_check_exists(dunce::simplified(path))?;
    #[cfg(not(windows))]
    let path = std::fs::canonicalize(path)?;
    Ok(path)
}

#[cfg(windows)]
mod imp {
    use std::{
        borrow::Cow,
        collections::HashMap,
        path::{Path, PathBuf},
    };

    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::{
        Win32::{
            Foundation::ERROR_FILE_NOT_FOUND,
            System::Com::CoInitialize,
            UI::{
                Shell::{
                    ILCreateFromPathW, ILFree, SHELLEXECUTEINFOW, SHOpenFolderAndSelectItems,
                    ShellExecuteExW,
                },
                WindowsAndMessaging::SW_SHOWNORMAL,
            },
        },
        core::{HSTRING, PCWSTR, w},
    };

    pub fn reveal_items_in_dir(paths: &[PathBuf]) -> crate::Result<()> {
        if paths.is_empty() {
            return Ok(());
        }

        let mut grouped_paths: HashMap<Cow<Path>, Vec<&Path>> = HashMap::new();
        for path in paths {
            let parent = crate::windows_shell_path::shell_parent_path(path)
                .ok_or_else(|| crate::Error::NoParent(path.to_path_buf()))?;
            grouped_paths.entry(parent).or_default().push(path);
        }

        let _ = unsafe { CoInitialize(None) };

        for (parent, to_reveals) in grouped_paths {
            let parent_item_id_list = OwnedItemIdList::new(&parent)?;
            let to_reveals_item_id_list = to_reveals
                .iter()
                .map(|to_reveal| OwnedItemIdList::new(to_reveal))
                .collect::<crate::Result<Vec<_>>>()?;
            if let Err(e) = unsafe {
                SHOpenFolderAndSelectItems(
                    parent_item_id_list.item,
                    Some(
                        &to_reveals_item_id_list
                            .iter()
                            .map(|item| item.item)
                            .collect::<Vec<_>>(),
                    ),
                    0,
                )
            } {
                // from https://github.com/electron/electron/blob/10d967028af2e72382d16b7e2025d243b9e204ae/shell/common/platform_util_win.cc#L302
                // On some systems, the above call mysteriously fails with "file not
                // found" even though the file is there.  In these cases, ShellExecute()
                // seems to work as a fallback (although it won't select the file).
                //
                // Note: we only handle the first file here if multiple of are present
                if e.code().0 == ERROR_FILE_NOT_FOUND.0 as i32 {
                    let first_path = to_reveals[0];
                    let is_dir = first_path.is_dir();
                    let mut info = SHELLEXECUTEINFOW {
                        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as _,
                        nShow: SW_SHOWNORMAL.0,
                        lpFile: PCWSTR(parent_item_id_list.hstring.as_ptr()),
                        lpClass: if is_dir { w!("folder") } else { PCWSTR::null() },
                        lpVerb: if is_dir {
                            w!("explore")
                        } else {
                            PCWSTR::null()
                        },
                        ..Default::default()
                    };

                    unsafe { ShellExecuteExW(&mut info) }?;
                }
            }
        }

        Ok(())
    }

    struct OwnedItemIdList {
        hstring: HSTRING,
        item: *const ITEMIDLIST,
    }

    impl OwnedItemIdList {
        fn new(path: &Path) -> crate::Result<Self> {
            let path_hstring = HSTRING::from(path);
            let item_id_list = unsafe { ILCreateFromPathW(&path_hstring) };
            if item_id_list.is_null() {
                Err(crate::Error::FailedToConvertPathToItemIdList(
                    path.to_owned(),
                ))
            } else {
                Ok(Self {
                    hstring: path_hstring,
                    item: item_id_list,
                })
            }
        }
    }

    impl Drop for OwnedItemIdList {
        fn drop(&mut self) {
            if !self.item.is_null() {
                unsafe { ILFree(Some(self.item)) };
            }
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod imp {
    use super::*;
    use std::collections::HashMap;
    use std::path::PathBuf;

    pub fn reveal_items_in_dir(paths: &[PathBuf]) -> crate::Result<()> {
        // The entire one-shot connection lives inside block_on on its own
        // thread. This also avoids nesting a Tokio runtime in an async caller.
        std::thread::scope(|s| {
            s.spawn(|| zbus::block_on(reveal_items_in_dir_async(paths)))
                .join()
                .unwrap_or_else(|e| std::panic::resume_unwind(e))
        })
    }

    async fn reveal_items_in_dir_async(paths: &[PathBuf]) -> crate::Result<()> {
        let connection = zbus::Connection::session().await?;

        match reveal_with_filemanager1(paths, &connection).await {
            Ok(()) => Ok(()),
            Err(error) => {
                // Fall back to the portal for the first item, as before.
                if let Some(first_path) = paths.first() {
                    reveal_with_open_uri_portal(first_path, &connection).await
                } else {
                    Err(error)
                }
            }
        }
    }

    async fn reveal_with_filemanager1(
        paths: &[PathBuf],
        connection: &zbus::Connection,
    ) -> crate::Result<()> {
        let uris: std::result::Result<Vec<_>, _> = paths
            .iter()
            .map(|path| {
                url::Url::from_file_path(path)
                    .map_err(|_| crate::Error::FailedToConvertPathToFileUrl)
            })
            .collect();
        let uris = uris?;
        let uri_strs: Vec<&str> = uris.iter().map(|uri| uri.as_str()).collect();

        connection
            .call_method(
                Some("org.freedesktop.FileManager1"),
                "/org/freedesktop/FileManager1",
                Some("org.freedesktop.FileManager1"),
                "ShowItems",
                &(uri_strs, ""),
            )
            .await?;
        Ok(())
    }

    async fn reveal_with_open_uri_portal(
        path: &Path,
        connection: &zbus::Connection,
    ) -> crate::Result<()> {
        // The OpenURI portal's real OpenDirectory signature is (s,h,a{sv}) -> o.
        // Pass a read-only local file descriptor, not a string URI.
        use std::os::unix::fs::OpenOptionsExt;

        // Only a regular file or a directory is a valid portal item. Use
        // nonblocking/no-follow flags to avoid a renamed FIFO blocking this
        // request while opening it. The canonicalized source is validated
        // again on the resulting descriptor.
        let metadata = path.metadata()?;
        if !metadata.is_file() && !metadata.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "portal item must be a regular file or directory",
            )
            .into());
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() && !metadata.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "portal item must be a regular file or directory",
            )
            .into());
        }
        let options: HashMap<&str, zbus::OwnedVariant> = HashMap::new();
        let reply = connection
            .call_method(
                Some("org.freedesktop.portal.Desktop"),
                "/org/freedesktop/portal/desktop",
                Some("org.freedesktop.portal.OpenURI"),
                "OpenDirectory",
                &("", zbus::Fd::from(&file), options),
            )
            .await?;
        let _: zbus::OwnedObjectPath = reply.body().deserialize()?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{
            fs::{File, OpenOptions},
            io::{Read, Write},
            sync::{
                Arc, Mutex,
                atomic::{AtomicBool, Ordering},
            },
            time::{SystemTime, UNIX_EPOCH},
        };

        #[derive(Default)]
        struct Calls {
            rejected: AtomicBool,
            file_manager: Mutex<Vec<Vec<String>>>,
            portal: Mutex<Vec<Vec<u8>>>,
        }

        struct FakeFileManager(Arc<Calls>);
        #[zbus::interface(name = "org.freedesktop.FileManager1")]
        impl FakeFileManager {
            fn show_items(&self, uris: Vec<String>, startup_id: String) -> zbus::fdo::Result<()> {
                assert!(startup_id.is_empty());
                self.0.file_manager.lock().unwrap().push(uris);
                if self.0.rejected.load(Ordering::SeqCst) {
                    Err(zbus::fdo::Error::Failed("synthetic rejection".into()))
                } else {
                    Ok(())
                }
            }
        }

        struct FakeOpenUri(Arc<Calls>);
        #[zbus::interface(name = "org.freedesktop.portal.OpenURI")]
        impl FakeOpenUri {
            fn open_directory(
                &self,
                parent_window: String,
                fd: zbus::OwnedFd,
                options: HashMap<String, zbus::OwnedVariant>,
            ) -> zbus::fdo::Result<zbus::OwnedObjectPath> {
                assert!(parent_window.is_empty());
                assert!(options.is_empty());
                let fd: std::os::fd::OwnedFd = fd.into();
                let mut file = File::from(fd);
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).unwrap();
                self.0.portal.lock().unwrap().push(bytes);
                Ok(zbus::OwnedObjectPath::try_from(
                    "/org/freedesktop/portal/desktop/request/test/probe",
                )
                .unwrap())
            }
        }

        struct TestFile(PathBuf);
        impl Drop for TestFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        #[test]
        fn exact_portal_wire_types() {
            type PortalArgs<'a> = (&'a str, zbus::Fd<'a>, HashMap<&'a str, zbus::OwnedVariant>);
            assert_eq!(
                <PortalArgs<'_> as zbus::Type>::SIGNATURE.to_string(),
                "(sha{sv})"
            );
            assert_eq!(
                <zbus::OwnedObjectPath as zbus::Type>::SIGNATURE.to_string(),
                "o"
            );
        }

        #[test]
        #[ignore = "requires an isolated D-Bus session"]
        fn file_manager_then_portal_fallback_preserves_contract() {
            assert_eq!(
                std::env::var("KMLAPS_TEST_PRIVATE_DBUS").as_deref(),
                Ok("1"),
                "run only under dbus-run-session with KMLAPS_TEST_PRIVATE_DBUS=1"
            );
            let calls = Arc::new(Calls::default());
            // Use Tauri's persistent runtime to serve test connections after
            // setup returns, even if another crate enables zbus's Tokio feature.
            let (manager, portal) = tauri::async_runtime::block_on(async {
                let manager = zbus::connection::Builder::session()
                    .name("org.freedesktop.FileManager1")
                    .replace_existing_names(false)
                    .allow_name_replacements(false)
                    .serve_at(
                        "/org/freedesktop/FileManager1",
                        FakeFileManager(calls.clone()),
                    )
                    .build()
                    .await
                    .unwrap();
                let portal = zbus::connection::Builder::session()
                    .name("org.freedesktop.portal.Desktop")
                    .replace_existing_names(false)
                    .allow_name_replacements(false)
                    .serve_at(
                        "/org/freedesktop/portal/desktop",
                        FakeOpenUri(calls.clone()),
                    )
                    .build()
                    .await
                    .unwrap();
                (manager, portal)
            });
            let marker = b"synthetic opener test";
            let suffix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("laps-opener-{}-{suffix}.txt", std::process::id()));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            let path = TestFile(path);
            file.write_all(marker).unwrap();
            drop(file);

            let paths = [path.0.clone()];
            let uri = url::Url::from_file_path(&path.0).unwrap().to_string();
            reveal_items_in_dir(&paths).unwrap();
            assert_eq!(*calls.file_manager.lock().unwrap(), vec![vec![uri.clone()]]);
            assert!(calls.portal.lock().unwrap().is_empty());

            calls.rejected.store(true, Ordering::SeqCst);
            reveal_items_in_dir(&paths).unwrap();
            assert_eq!(
                *calls.file_manager.lock().unwrap(),
                vec![vec![uri.clone()], vec![uri]]
            );
            assert_eq!(*calls.portal.lock().unwrap(), vec![marker.to_vec()]);
            drop((manager, portal));
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::{NSArray, NSString, NSURL};
    use std::path::PathBuf;

    pub fn reveal_items_in_dir(paths: &[PathBuf]) -> crate::Result<()> {
        // these AppKit calls are only `unsafe` before objc2-app-kit 0.3.2
        #[allow(unused_unsafe)]
        unsafe {
            let mut urls = Vec::new();

            for path in paths {
                let path = path.to_string_lossy();
                let path = NSString::from_str(&path);
                let url = NSURL::fileURLWithPath(&path);

                urls.push(url);
            }

            let urls = NSArray::from_retained_slice(&urls);

            let workspace = NSWorkspace::new();
            workspace.activateFileViewerSelectingURLs(&urls);
        }

        Ok(())
    }
}

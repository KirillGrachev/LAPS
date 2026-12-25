//! WebView2 Runtime pre-check before the Tauri window is created.
//!
//! Without WebView2 the app UI cannot be rendered: the process stays alive
//! but no window ever appears. Before Tauri initialization the registry is
//! probed (three locations of the EdgeUpdate client key: per-machine,
//! WOW6432Node and per-user), and when the runtime is missing a native
//! MessageBox offers to open the official download page.
//!
//! The installer ships a bundled WebView2 bootstrapper
//! (`webviewInstallMode: embedBootstrapper`); the manual check is needed for
//! non-standard environments. Disable it with `KMLAPS_SKIP_WEBVIEW_CHECK=1`.

use windows::core::w;
use windows::Win32::System::Registry::{
    RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, RRF_RT_REG_SZ,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDYES, MB_ICONWARNING, MB_YESNO, SW_SHOWNORMAL,
};

/// WebView2 Runtime client GUID in the EdgeUpdate key - the only place
/// where it is defined.
const WEBVIEW2_CLIENT_GUID: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

/// Base locations of the EdgeUpdate client key branch (per-machine and
/// WOW6432Node for 32-bit apps on 64-bit Windows).
const EDGE_UPDATE_ROOT: &str = r"SOFTWARE\Microsoft\EdgeUpdate\Clients";
const WOW_EDGE_UPDATE_ROOT: &str = r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients";

/// Empty version the runtime writes on a partial install.
const EMPTY_RUNTIME_VERSION: &str = "0.0.0.0";

/// RAII guard for a registry key handle: closes it on any exit path.
struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

/// Full key name of the WebView2 client under the given registry branch.
fn clients_subkey(root: &str) -> String {
    format!(r"{root}\{}", WEBVIEW2_CLIENT_GUID)
}

/// Reads the `pv` value (runtime version) from the client key.
fn read_version(root: HKEY, subkey: &str) -> Option<String> {
    unsafe {
        let mut key = HKEY::default();
        let subkey = windows::core::HSTRING::from(subkey);
        if RegOpenKeyExW(root, &subkey, None, KEY_READ, &mut key).is_err() {
            return None;
        }
        // The guard closes the key on every exit path, including the successful one.
        let key = RegKey(key);
        let value = windows::core::HSTRING::from("pv");
        let mut size = 0u32;
        let probed = RegGetValueW(
            key.0,
            None,
            &value,
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        );
        if probed.is_err() || size == 0 {
            return None;
        }
        // size is the string length in bytes (UTF-16); +1 char for the NUL terminator.
        let mut buffer: Vec<u16> = vec![0; size as usize / std::mem::size_of::<u16>() + 1];
        let read = RegGetValueW(
            key.0,
            None,
            &value,
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut size),
        );
        if read.is_err() {
            return None;
        }
        let len = buffer
            .iter()
            .position(|&ch| ch == 0)
            .unwrap_or(buffer.len());
        Some(String::from_utf16_lossy(&buffer[..len]))
    }
}

/// Whether the WebView2 Runtime is installed (any of the three key
/// locations holds a non-empty version).
pub fn webview2_runtime_installed() -> bool {
    [
        read_version(HKEY_LOCAL_MACHINE, &clients_subkey(EDGE_UPDATE_ROOT)),
        read_version(HKEY_LOCAL_MACHINE, &clients_subkey(WOW_EDGE_UPDATE_ROOT)),
        read_version(HKEY_CURRENT_USER, &clients_subkey(EDGE_UPDATE_ROOT)),
    ]
    .iter()
    .any(|version| {
        version
            .as_ref()
            .is_some_and(|v| !v.trim().is_empty() && v != EMPTY_RUNTIME_VERSION)
    })
}

/// Native dialog: the runtime is missing, offer to open the download page.
pub fn report_missing_runtime() {
    const DOWNLOAD_URL: &str = "https://developer.microsoft.com/microsoft-edge/webview2/";

    let text = w!(
        "Не найден Microsoft Edge WebView2 Runtime: без него интерфейс приложения не отобразится\n\n\
         Отправить вас на официальную страницу загрузки WebView2 Runtime?\n\n\
         (В корпоративной сети установите Evergreen Bootstrapper или offline-инсталлятор \
         из внутреннего репозитория ПО)"
    );
    let caption = w!("KMAruda LAPS: отсутствует WebView2 Runtime");
    unsafe {
        let answer = MessageBoxW(None, text, caption, MB_YESNO | MB_ICONWARNING);
        if answer == IDYES {
            let url = windows::core::HSTRING::from(DOWNLOAD_URL);
            let operation = w!("open");
            let _ = ShellExecuteW(None, operation, &url, None, None, SW_SHOWNORMAL);
        }
    }
}

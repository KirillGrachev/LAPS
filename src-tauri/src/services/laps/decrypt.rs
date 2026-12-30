//! Native decryption of `msLAPS-EncryptedPassword` (Windows LAPS).
//!
//! Windows LAPS stores the password as a DPAPI-NG blob (CNG group protection):
//! a CMS `EnvelopedData` whose content key is wrapped under a KEK derived
//! from the domain's **KDS root key**. The blob contains no key - only a key
//! identifier; an authorized subject fetches the needed L0/L1/L2-tree node
//! from the domain controller via MS-GKDI and derives the KEK downward.
//!
//! Decryption goes through **the same system API as the official Windows LAPS
//! module**: `lapsutil.dll!DecryptNormalMode`. This is deliberate:
//! * `DecryptNormalMode` understands the Windows LAPS envelope format and
//!   performs the MS-GKDI request itself, so we need no ASN.1/RPC of our own;
//! * for an explicit account, `LogonWithCredentials` creates a Windows token
//!   for that account, and KDS decryption runs **under that identity**, not
//!   under the process identity. The old PowerShell version worked exactly
//!   this way (it spawned a child process under the entered account), which
//!   is why it could show the password.
//!
//! If `lapsutil.dll` is unavailable (very old Windows without Windows LAPS),
//! the `NCryptUnprotectSecret` fallback remains - but only for an SSO session,
//! where the process already runs under the needed account. The fallback is
//! deliberately forbidden for an explicit account: otherwise the password
//! could be decrypted under a different subject than the one the operator
//! chose.

/// Account under which KDS decryption must be performed.
///
/// This differs from the LDAP-bind credentials: bind may run under a service
/// account, while KDS checks the Windows identity itself. Therefore the token
/// is created separately via `LogonWithCredentials`.
///
/// The owned strings are needed so the blocking `lapsutil` call can be moved
/// into `spawn_blocking`: the password is copied into `Zeroizing` and wiped
/// when the struct is dropped.
///
/// On non-Windows builds the struct is only created (for session validation)
/// but never read: decryption is unavailable there.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct DecryptIdentity {
    /// NetBIOS domain (`COMPANY`). `None` - UPN/local account; for a short
    /// name the domain is substituted from `USERDOMAIN` if the app runs
    /// under a domain account.
    pub domain: Option<String>,
    /// `user` or `user@company.ru`.
    pub user: String,
    /// Session password copy, wiped on drop.
    pub password: zeroize::Zeroizing<String>,
}

impl DecryptIdentity {
    /// Diagnostic label: `COMPANY\user` or `user@company.ru`.
    /// The password never appears here.
    pub fn label(&self) -> String {
        match &self.domain {
            Some(domain) => format!("{domain}\\{}", self.user),
            None => self.user.clone(),
        }
    }
}

/// Decrypts the DPAPI-NG blob and parses the Windows LAPS JSON password.
///
/// `identity = None` - SSO/current process account.
/// `identity = Some(...)` - explicit logon: a token for the given account
/// is created, and decryption runs under it.
///
/// The error is returned as a short technical string without secrets:
/// a Win32/HRESULT code and a plain reason. The UI shows it as diagnostics,
/// not as an operation failure: the computer card stays accessible.
#[cfg(windows)]
pub fn decrypt_windows_laps_password(
    candidates: &[&[u8]],
    identity: Option<&DecryptIdentity>,
) -> Result<super::parse::WindowsPlainPassword, String> {
    match LapsUtil::load() {
        Ok(laps) => {
            let mut errors = Vec::new();
            if let Some(identity) = identity {
                // Try the network token from `LogonWithCredentials` first: it
                // suffices for KDS in the common case. Only if it fails, create
                // a full primary token via `LogonUser(INTERACTIVE)`:
                // network-only tokens sometimes lack the groups KDS checks.
                // This keeps successful lookups to one logon instead of two.
                match laps.logon(identity) {
                    Ok(token) => {
                        if let Some(plain) = try_lapsutil_candidates(
                            &laps,
                            Some(&token),
                            candidates,
                            "lapsutil-explicit",
                            &mut errors,
                        ) {
                            return Ok(plain);
                        }
                    }
                    Err(error) => errors.push(format!("токен lapsutil-explicit: {error}")),
                }
                match laps.logon_interactive(identity) {
                    Ok(token) => {
                        if let Some(plain) = try_lapsutil_candidates(
                            &laps,
                            Some(&token),
                            candidates,
                            "interactive-explicit",
                            &mut errors,
                        ) {
                            return Ok(plain);
                        }
                    }
                    Err(error) => errors.push(format!("токен interactive-explicit: {error}")),
                }
            } else if let Some(plain) = try_lapsutil_candidates(
                &laps,
                None,
                candidates,
                "integrated-current-user",
                &mut errors,
            ) {
                // SSO: the logon account is the current Windows account.
                return Ok(plain);
            }

            // NCrypt cannot use an explicit Windows token - only SSO/current
            // process. This path is forbidden for explicit logon: otherwise
            // the password would be decrypted under the system account, not
            // the logon account.
            if identity.is_none() {
                for (index, blob) in candidates.iter().enumerate() {
                    match decrypt_with_ncrypt(blob) {
                        Ok(plain) => return Ok(plain),
                        Err(error) => errors.push(format!(
                            "NCrypt вариант {} ({} байт): {error}",
                            index + 1,
                            blob.len()
                        )),
                    }
                }
            }

            Err(summarize_decrypt_errors(&errors))
        }
        Err(load_error) => {
            if identity.is_some() {
                Err(format!(
                    "{load_error}; для дешифровки под явной учётной записью \
                     требуется модуль Windows LAPS"
                ))
            } else {
                let mut errors = vec![load_error];
                for (index, blob) in candidates.iter().enumerate() {
                    match decrypt_with_ncrypt(blob) {
                        Ok(plain) => return Ok(plain),
                        Err(error) => errors.push(format!(
                            "NCrypt вариант {} ({} байт): {error}",
                            index + 1,
                            blob.len()
                        )),
                    }
                }
                Err(summarize_decrypt_errors(&errors))
            }
        }
    }
}

/// Short reason for the card: without the full list of attempts.
/// Details stay in the tracing log, not in the UI.
#[cfg_attr(not(windows), allow(dead_code))]
fn summarize_decrypt_errors(errors: &[String]) -> String {
    tracing::warn!(
        attempts = errors.len(),
        diagnostics = %errors.join("; "),
        "LAPS: полная диагностика дешифровки"
    );

    let mut codes: Vec<String> = errors
        .iter()
        .flat_map(|error| {
            error.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':'))
        })
        .map(|token| token.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != 'x' && c != 'X'))
        .filter(|token| {
            token.len() == 10
                && token.starts_with("0x")
                && token[2..].chars().all(|c| c.is_ascii_hexdigit())
        })
        .map(|token| format!("0x{}", token[2..].to_ascii_uppercase()))
        .collect();
    codes.sort_unstable();
    codes.dedup();

    let first = errors
        .first()
        .map(|error| error.chars().take(140).collect::<String>())
        .unwrap_or_else(|| "ошибка дешифровки Windows LAPS".to_string());
    let codes = if codes.is_empty() {
        String::new()
    } else {
        format!("; коды: {}", codes.join(", "))
    };

    format!(
        "не удалось расшифровать пароль; попыток: {}{codes}; первая ошибка: {first}",
        errors.len()
    )
}

/// Iterates candidates and both `DecryptNormalMode` modes
/// (`flags=0` - normal, `0x20000000` - local KDS), collecting **all** errors.
/// Otherwise diagnostics would show only the last (knowingly wrong)
/// variant and hide the error of the correct candidate.
#[cfg(windows)]
fn try_lapsutil_candidates(
    laps: &LapsUtil,
    token: Option<&Token>,
    candidates: &[&[u8]],
    label: &str,
    errors: &mut Vec<String>,
) -> Option<super::parse::WindowsPlainPassword> {
    for (index, blob) in candidates.iter().enumerate() {
        for flags in [0_u32, 0x2000_0000_u32] {
            match laps.decrypt(token, blob, flags) {
                Ok(plain) => {
                    tracing::debug!(
                        identity = label,
                        candidate = index + 1,
                        bytes = blob.len(),
                        flags = format_args!("0x{flags:08X}"),
                        "LAPS: кандидат заголовка расшифрован"
                    );
                    return Some(plain);
                }
                Err(error) => errors.push(format!(
                    "{label}: вариант {} ({} байт, flags=0x{flags:08X}): {error}",
                    index + 1,
                    blob.len()
                )),
            }
        }
    }
    None
}

/// On non-Windows, Windows LAPS decryption is unavailable: the app is
/// deliberately designed for Windows domain networks. The computer card
/// stays accessible (password is not shown).
#[cfg(not(windows))]
pub fn decrypt_windows_laps_password(
    _candidates: &[&[u8]],
    _identity: Option<&DecryptIdentity>,
) -> Result<super::parse::WindowsPlainPassword, String> {
    Err("дешифровка Windows LAPS доступна только в Windows-сборке".to_string())
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::ptr::null_mut;

    use windows::core::{s, HSTRING, PCWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, FreeLibrary, LocalFree, HANDLE, HLOCAL, HMODULE,
    };
    use windows::Win32::Security::{
        LogonUserW, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
    };
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

    use zeroize::Zeroize;

    use super::DecryptIdentity;

    /// `DecryptNormalMode` from lapsutil.dll: (token, blob, len, flags, out, out_len).
    type DecryptNormalModeFn =
        unsafe extern "system" fn(HANDLE, *const u8, u32, u32, *mut *mut u8, *mut u32) -> u32;

    /// `LogonWithCredentials` from lapsutil.dll: (domain, user, password, out_token).
    type LogonWithCredentialsFn =
        unsafe extern "system" fn(PCWSTR, PCWSTR, PCWSTR, *mut HANDLE) -> u32;

    /// Account token; closed when it goes out of scope.
    pub(super) struct Token(pub(super) HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Loaded `lapsutil.dll` with the required exports.
    pub(super) struct LapsUtil {
        module: HMODULE,
        decrypt: DecryptNormalModeFn,
        logon: LogonWithCredentialsFn,
    }

    impl Drop for LapsUtil {
        fn drop(&mut self) {
            if !self.module.is_invalid() {
                unsafe {
                    let _ = FreeLibrary(self.module);
                }
            }
        }
    }

    impl LapsUtil {
        /// Loads the system Windows LAPS module.
        ///
        /// Resolve the shared system directory through Win32, with no
        /// environment or working-directory fallback.
        /// The target is loaded by its absolute path.
        pub(super) fn load() -> Result<Self, String> {
            let path = system_lapsutil_path(|buffer| unsafe { GetSystemDirectoryW(Some(buffer)) })?;
            if !path.is_file() {
                return Err(format!("модуль Windows LAPS не найден: {}", path.display()));
            }

            let module = unsafe { LoadLibraryW(PCWSTR(HSTRING::from(path.as_os_str()).as_ptr())) }
                .map_err(|e| format!("LoadLibrary({}): {}", path.display(), e))?;

            let decrypt = match symbol::<DecryptNormalModeFn>(module, s!("DecryptNormalMode")) {
                Ok(function) => function,
                Err(error) => {
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(format!("{}: {}", path.display(), error));
                }
            };
            let logon = match symbol::<LogonWithCredentialsFn>(module, s!("LogonWithCredentials")) {
                Ok(function) => function,
                Err(error) => {
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(format!("{}: {}", path.display(), error));
                }
            };

            Ok(Self {
                module,
                decrypt,
                logon,
            })
        }

        /// Creates a Windows token for the explicit account.
        ///
        /// The password is passed in a UTF-16 buffer and wiped right after
        /// the call. The token is closed by `Token::drop`.
        pub(super) fn logon(&self, identity: &DecryptIdentity) -> Result<Token, String> {
            let user = wide(&identity.user);
            let domain = identity.domain.as_deref().map(wide);
            let mut password = wide(identity.password.as_str());
            let mut token = HANDLE::default();

            let code = unsafe {
                (self.logon)(
                    domain
                        .as_ref()
                        .map(|value| PCWSTR(value.as_ptr()))
                        .unwrap_or(PCWSTR::null()),
                    PCWSTR(user.as_ptr()),
                    PCWSTR(password.as_ptr()),
                    &mut token,
                )
            };
            password.zeroize();

            if code != 0 {
                // The native call may have managed to return a handle even on error.
                if !token.is_invalid() {
                    unsafe {
                        let _ = CloseHandle(token);
                    }
                }
                return Err(format!("LogonWithCredentials: {}", win32_error(code)));
            }
            if token.is_invalid() {
                return Err("LogonWithCredentials вернул пустой токен".to_string());
            }
            Ok(Token(token))
        }

        /// Second way to get a token: a full interactive logon.
        ///
        /// `LogonWithCredentials` may hand out a network-only token without
        /// the full group set; for KDS ACLs this sometimes yields 0x8009002C
        /// even when AD rights exist. `LogonUserW(INTERACTIVE)` gives a
        /// primary token with groups; if policy forbids local logon for the
        /// service account, the error simply lands in diagnostics.
        pub(super) fn logon_interactive(
            &self,
            identity: &DecryptIdentity,
        ) -> Result<Token, String> {
            let user = wide(&identity.user);
            let domain = identity.domain.as_deref().map(wide);
            let mut password = wide(identity.password.as_str());
            let mut token = HANDLE::default();

            let result = unsafe {
                LogonUserW(
                    PCWSTR(user.as_ptr()),
                    domain
                        .as_ref()
                        .map(|value| PCWSTR(value.as_ptr()))
                        .unwrap_or(PCWSTR::null()),
                    PCWSTR(password.as_ptr()),
                    LOGON32_LOGON_INTERACTIVE,
                    LOGON32_PROVIDER_DEFAULT,
                    &mut token,
                )
            };
            password.zeroize();

            if let Err(error) = result {
                if !token.is_invalid() {
                    unsafe {
                        let _ = CloseHandle(token);
                    }
                }
                return Err(format!(
                    "LogonUser(INTERACTIVE): {}",
                    win32_error(error.code().0 as u32)
                ));
            }
            if token.is_invalid() {
                return Err("LogonUser(INTERACTIVE) вернул пустой токен".to_string());
            }
            Ok(Token(token))
        }

        /// Decrypts the inner DPAPI-NG blob.
        ///
        /// `flags = 0`: normal mode (not recovery, not local KDS). Output is
        /// UTF-16LE JSON; the buffer is owned by us and freed with `LocalFree`.
        pub(super) fn decrypt(
            &self,
            token: Option<&Token>,
            blob: &[u8],
            flags: u32,
        ) -> Result<super::super::parse::WindowsPlainPassword, String> {
            if blob.len() > u32::MAX as usize {
                return Err("блок LAPS слишком велик".to_string());
            }

            let mut out: *mut u8 = null_mut();
            let mut out_len: u32 = 0;
            let code = unsafe {
                (self.decrypt)(
                    token.map(|value| value.0).unwrap_or_default(),
                    blob.as_ptr(),
                    blob.len() as u32,
                    flags,
                    &mut out,
                    &mut out_len,
                )
            };

            if code != 0 {
                free_output(out);
                return Err(format!("DecryptNormalMode: {}", laps_error(code)));
            }
            if out.is_null() || out_len == 0 {
                free_output(out);
                return Err("DecryptNormalMode вернул пустой результат".to_string());
            }

            // SAFETY: on success the API allocated exactly out_len bytes for out.
            let plaintext = unsafe { std::slice::from_raw_parts_mut(out, out_len as usize) };
            let parsed = super::super::parse::parse_windows_plain_payload(plaintext);
            plaintext.zeroize();
            free_output(out);

            parsed.ok_or_else(|| "расшифрованный блок не является JSON LAPS".to_string())
        }
    }

    fn symbol<T: Copy>(module: HMODULE, name: windows::core::PCSTR) -> Result<T, String> {
        let Some(proc) = (unsafe { GetProcAddress(module, name) }) else {
            return Err(format!("экспорт {:?} не найден", name));
        };
        // SAFETY: the address comes from GetProcAddress and is cast to the
        // signature declared in lapsutil.dll (matches lapspsh.dll's P/Invoke).
        Ok(unsafe { std::mem::transmute_copy(&proc) })
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    const MAX_SYSTEM_DIRECTORY_UNITS: usize = 32_768;

    /// Isolate the path query so failure and buffer-size handling can be tested
    /// without loading a real DLL.
    fn system_lapsutil_path(
        mut read_system_directory: impl FnMut(&mut [u16]) -> u32,
    ) -> Result<PathBuf, String> {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        let mut buffer = vec![0u16; 260];
        let mut length = read_system_directory(&mut buffer) as usize;
        if length == 0 {
            return Err("GetSystemDirectoryW failed".into());
        }
        // On insufficient space the return value is the required buffer size.
        // Retry once, with enough space for a terminator in either case.
        if length >= buffer.len() {
            if length >= MAX_SYSTEM_DIRECTORY_UNITS {
                return Err("GetSystemDirectoryW path is too long".into());
            }
            buffer.resize(length + 1, 0);
            length = read_system_directory(&mut buffer) as usize;
        }
        if length == 0 || length >= buffer.len() || buffer[length] != 0 {
            return Err("GetSystemDirectoryW returned an incomplete path".into());
        }
        if buffer[..length].contains(&0) {
            return Err("GetSystemDirectoryW returned an invalid path".into());
        }
        let root = PathBuf::from(OsString::from_wide(&buffer[..length]));
        if !root.is_absolute() {
            return Err("GetSystemDirectoryW returned a non-absolute path".into());
        }
        Ok(root
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("Modules")
            .join("LAPS")
            .join("lapsutil.dll"))
    }

    fn free_output(pointer: *mut u8) {
        if !pointer.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(pointer.cast::<c_void>())));
            }
        }
    }

    /// `LogonWithCredentials` Win32 code -> plain reason.
    fn win32_error(code: u32) -> String {
        let text = std::io::Error::from_raw_os_error(code as i32).to_string();
        format!("0x{code:08X} ({text})")
    }

    /// `DecryptNormalMode` code -> plain reason.
    ///
    /// 0x8009002C - NTE_NOT_FOUND/"no access to the key": this is exactly the
    /// code the cmdlet treats as Unauthorized (the account lacks KDS rights).
    fn laps_error(code: u32) -> String {
        let hint = match code {
            0x8009_002C => "учётная запись не авторизована на дешифровку LAPS (KDS)",
            0x8007_0005 => "доступ запрещён (нет прав на ключ KDS или атрибут LAPS)",
            0x8007_052E => "неверный пароль учётной записи дешифровки",
            _ => "ошибка Windows LAPS",
        };
        format!("0x{code:08X} ({hint})")
    }

    #[cfg(test)]
    mod system_path_tests {
        use super::*;

        fn simulate_directory(value: &str, buffer: &mut [u16]) -> u32 {
            let path: Vec<u16> = value.encode_utf16().collect();
            let required = path.len() + 1;
            if required > buffer.len() {
                return required as u32;
            }
            buffer[..path.len()].copy_from_slice(&path);
            buffer[path.len()] = 0;
            path.len() as u32
        }

        #[test]
        fn system_path_uses_reported_nondefault_drive() {
            let path = system_lapsutil_path(|buffer| {
                simulate_directory(r"X:\WIN-EXAMPLE\System32", buffer)
            })
            .expect("synthetic system path");
            assert_eq!(
                path,
                PathBuf::from(
                    r"X:\WIN-EXAMPLE\System32\WindowsPowerShell\v1.0\Modules\LAPS\lapsutil.dll"
                )
            );
        }

        #[test]
        fn system_path_fails_closed_when_api_fails_or_path_is_relative() {
            assert!(system_lapsutil_path(|_| 0).is_err());
            assert!(system_lapsutil_path(|buffer| {
                simulate_directory(r"relative\System32", buffer)
            })
            .is_err());
            assert!(
                system_lapsutil_path(|buffer| { simulate_directory(r"X:System32", buffer) })
                    .is_err()
            );
        }

        #[test]
        fn system_path_retries_reported_buffer_size_once() {
            let directory = format!(r"X:\{}\System32", "x".repeat(300));
            let mut calls = 0;
            let path = system_lapsutil_path(|buffer| {
                calls += 1;
                simulate_directory(&directory, buffer)
            })
            .expect("synthetic resized path");
            assert_eq!(calls, 2);
            assert!(path.starts_with(PathBuf::from(directory)));
        }

        #[test]
        fn system_path_rejects_overflow_and_incomplete_second_read() {
            let mut oversized_calls = 0;
            assert!(system_lapsutil_path(|_| {
                oversized_calls += 1;
                MAX_SYSTEM_DIRECTORY_UNITS as u32
            })
            .is_err());
            assert_eq!(oversized_calls, 1);

            let mut retries = 0;
            assert!(system_lapsutil_path(|_| {
                retries += 1;
                512 + retries * 100
            })
            .is_err());
            assert_eq!(retries, 2);
        }

        #[test]
        fn system_path_rejects_embedded_nul_or_missing_terminator() {
            assert!(system_lapsutil_path(|buffer| {
                buffer[..4].copy_from_slice(&[88, 58, 0, 65]);
                4
            })
            .is_err());
            assert!(system_lapsutil_path(|buffer| {
                buffer[..4].copy_from_slice(&[88, 58, 92, 65]);
                3
            })
            .is_err());
        }
    }
}

#[cfg(windows)]
use win::{LapsUtil, Token};

/// Direct DPAPI-NG call via CNG. Kept for very old builds where
/// `lapsutil.dll` is missing, and for SSO. Unlike the LAPS API, it cannot
/// work under a separate token - only under the current process.
#[cfg(windows)]
fn decrypt_with_ncrypt(blob: &[u8]) -> Result<super::parse::WindowsPlainPassword, String> {
    use windows::Win32::Security::Cryptography::{
        NCryptFreeBuffer, NCryptUnprotectSecret, NCRYPT_SILENT_FLAG,
    };

    let mut plain_ptr: *mut u8 = std::ptr::null_mut();
    let mut plain_len: u32 = 0;

    let status = unsafe {
        NCryptUnprotectSecret(
            None,
            NCRYPT_SILENT_FLAG,
            blob,
            None,
            None,
            &mut plain_ptr,
            &mut plain_len,
        )
    };

    if let Err(error) = status {
        if !plain_ptr.is_null() {
            unsafe {
                let _ = NCryptFreeBuffer(plain_ptr.cast());
            }
        }
        return Err(format!(
            "NCryptUnprotectSecret: HRESULT 0x{:08X}",
            error.code().0
        ));
    }
    if plain_ptr.is_null() || plain_len == 0 {
        if !plain_ptr.is_null() {
            unsafe {
                let _ = NCryptFreeBuffer(plain_ptr.cast());
            }
        }
        return Err("NCryptUnprotectSecret: пустой результат".to_string());
    }

    let plaintext = unsafe { std::slice::from_raw_parts_mut(plain_ptr, plain_len as usize) };
    let parsed = super::parse::parse_windows_plain_payload(plaintext);
    {
        use zeroize::Zeroize;
        plaintext.zeroize();
    }
    unsafe {
        let _ = NCryptFreeBuffer(plain_ptr.cast());
    }

    parsed.ok_or_else(|| "расшифрованный блок не является JSON LAPS".to_string())
}

#[cfg(test)]
mod diagnostic_tests {
    use super::summarize_decrypt_errors;

    #[test]
    fn summarizes_without_the_full_attempt_dump() {
        let errors = vec![
            "DOMAIN\\user: вариант 1 (1258 байт, flags=0x00000000): DecryptNormalMode: 0x8009002C (учётная запись не авторизована)".to_string(),
            "DOMAIN\\user: вариант 2 (1258 байт, flags=0x00000000): DecryptNormalMode: 0x8009002C (учётная запись не авторизована)".to_string(),
            "DOMAIN\\user: вариант 3 (1258 байт, flags=0x00000000): DecryptNormalMode: 0x80090005".to_string(),
        ];

        let summary = summarize_decrypt_errors(&errors);

        assert!(summary.contains("попыток: 3"));
        assert!(summary.contains("0x8009002C"));
        assert!(summary.contains("0x80090005"));
        assert!(!summary.contains("вариант 2"));
        assert!(summary.len() < 400, "{summary}");
    }
}

#[cfg(all(windows, test))]
mod tests {
    /// Checks that on a machine with Windows LAPS, lapsutil.dll loads and
    /// both exports are found. If the module is missing (old Windows), the
    /// test does not fail: the app then uses the NCrypt-fallback for SSO.
    #[test]
    fn loads_lapsutil_exports_when_installed() {
        match super::win::LapsUtil::load() {
            Ok(_) => {}
            Err(error) if error.contains("не найден") => {}
            Err(error) => panic!("lapsutil.dll найден, но не загрузился: {error}"),
        }
    }
}

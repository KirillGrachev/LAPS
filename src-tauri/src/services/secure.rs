//! Encryption of local application data.
//!
//! The config and the audit log contain the LDAP address, computer names,
//! account names and password-operation history. On Windows the audit lines
//! and the JSON config are encrypted with DPAPI in the current user context:
//! the file cannot be read on another machine, under another account, or
//! from a backup taken off the disk.
//!
//! On non-Windows builds (CI/development) encryption is not applied: the
//! product ships for Windows, where DPAPI is unavailable.

use zeroize::Zeroizing;

use crate::error::AppError;

/// Marker of an encrypted string. Lets old unencrypted logs be read after
/// an upgrade and distinguishes them from new records.
pub const ENCRYPTED_PREFIX: &str = "KMENC1:";

/// Extra entropy for DPAPI: the same user, but another application cannot
/// decrypt the log even if it obtains the file.
#[cfg(windows)]
const ENTROPY: &[u8] = b"KMAruda LAPS audit v1";

/// Separate DPAPI entropy for the encryption master key, so the audit path
/// and the key path cannot decrypt each other's blobs.
#[cfg(windows)]
const KEY_ENTROPY: &[u8] = b"KMAruda LAPS master key v1";

/// Encrypts an audit line. On Windows: DPAPI + base64; on other platforms
/// returns the original string (DPAPI is unavailable there).
pub fn seal_text(plain: &str) -> Result<String, AppError> {
    #[cfg(windows)]
    {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let sealed = protect(plain.as_bytes())?;
        Ok(format!("{ENCRYPTED_PREFIX}{}", STANDARD.encode(sealed)))
    }
    #[cfg(not(windows))]
    {
        let _ = plain;
        Ok(plain.to_string())
    }
}

/// Decrypts an audit line. `Ok(None)` means the line is not encrypted
/// (legacy format); an error means a corrupted or foreign ciphertext.
pub fn open_text(line: &str) -> Result<Option<Zeroizing<String>>, AppError> {
    let Some(encoded) = line.strip_prefix(ENCRYPTED_PREFIX) else {
        return Ok(None);
    };

    #[cfg(windows)]
    {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let sealed = STANDARD
            .decode(encoded)
            .map_err(|e| AppError::Audit(format!("повреждённая строка журнала: {e}")))?;
        let plain = unprotect(&sealed)?;
        // `plain.to_vec()` would leave a non-zeroized copy of the plaintext;
        // validate UTF-8 on the Zeroizing buffer itself and never print bytes in the error.
        let text = std::str::from_utf8(plain.as_slice())
            .map_err(|_| AppError::Audit("некорректная кодировка журнала".into()))?
            .to_string();
        Ok(Some(Zeroizing::new(text)))
    }
    #[cfg(not(windows))]
    {
        let _ = encoded;
        Err(AppError::Audit(
            "зашифрованный журнал доступен только в Windows-сборке".into(),
        ))
    }
}

#[cfg(windows)]
mod dpapi {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB;

    /// Input blobs (data and entropy) for CryptProtectData/CryptUnprotectData.
    pub(super) fn input_blobs(
        data: &[u8],
        entropy: &[u8],
    ) -> (CRYPT_INTEGER_BLOB, CRYPT_INTEGER_BLOB) {
        // Audit lines are far below 4 GiB, so the length always fits in u32;
        // overflow is impossible by the way the data is built.
        let len = u32::try_from(data.len()).expect("длина данных DPAPI всегда помещается в u32");
        (
            CRYPT_INTEGER_BLOB {
                cbData: len,
                pbData: data.as_ptr() as *mut u8,
            },
            CRYPT_INTEGER_BLOB {
                cbData: entropy.len() as u32,
                pbData: entropy.as_ptr() as *mut u8,
            },
        )
    }

    /// Copies the DPAPI result into an owned buffer, zeroes and frees the
    /// original buffer (its content is a secret).
    pub(super) unsafe fn drain_blob(output: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
        let len = output.cbData as usize;
        let mut data = vec![0u8; len];
        // All pbData access (copy, zeroing, LocalFree) is guarded by a single
        // null check, so the buffer is left untouched even if the caller
        // ever forgets its own check.
        if len > 0 && !output.pbData.is_null() {
            std::ptr::copy_nonoverlapping(output.pbData, data.as_mut_ptr(), len);
            std::ptr::write_bytes(output.pbData, 0, len);
            let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        }
        data
    }
}

#[cfg(windows)]
fn protect(data: &[u8]) -> Result<Vec<u8>, AppError> {
    use windows::core::PCWSTR;
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let (input, entropy) = dpapi::input_blobs(data, ENTROPY);
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| AppError::Internal(format!("DPAPI: не удалось зашифровать журнал: {e}")))?;

        if output.pbData.is_null() {
            return Err(AppError::Internal("DPAPI вернул пустой буфер".into()));
        }
        Ok(dpapi::drain_blob(&output))
    }
}

#[cfg(windows)]
fn unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, AppError> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let (input, entropy) = dpapi::input_blobs(data, ENTROPY);
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &input,
            None,
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| AppError::Audit(format!("DPAPI: не удалось расшифровать журнал: {e}")))?;

        if output.pbData.is_null() {
            return Err(AppError::Audit("DPAPI вернул пустой буфер".into()));
        }
        // Plaintext lands directly in the Zeroizing buffer; no intermediate
        // copy (to_vec), and the DPAPI buffer is zeroed and freed.
        let mut plain = Zeroizing::new(vec![0u8; output.cbData as usize]);
        std::ptr::copy_nonoverlapping(output.pbData, plain.as_mut_ptr(), output.cbData as usize);
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(plain)
    }
}

/// Wraps the encryption master key with DPAPI (current user + key entropy).
/// The envelope keeps the wrapped key at rest in a sidecar file; it can only
/// be unwrapped again in the same Windows user account on the same machine.
#[cfg(windows)]
pub(crate) fn seal_key(key: &[u8]) -> Result<Vec<u8>, AppError> {
    use windows::core::PCWSTR;
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let (input, entropy) = dpapi::input_blobs(key, KEY_ENTROPY);
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| AppError::Crypto(format!("DPAPI: не удалось зашифровать ключ: {e}")))?;

        if output.pbData.is_null() {
            return Err(AppError::Crypto("DPAPI вернул пустой буфер".into()));
        }
        Ok(dpapi::drain_blob(&output))
    }
}

/// Unwraps the encryption master key previously sealed with [`seal_key`].
#[cfg(windows)]
pub(crate) fn open_key(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, AppError> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let (input, entropy) = dpapi::input_blobs(sealed, KEY_ENTROPY);
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &input,
            None,
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| AppError::Crypto(format!("DPAPI: не удалось расшифровать ключ: {e}")))?;

        if output.pbData.is_null() {
            return Err(AppError::Crypto("DPAPI вернул пустой буфер".into()));
        }
        let mut plain = Zeroizing::new(vec![0u8; output.cbData as usize]);
        std::ptr::copy_nonoverlapping(output.pbData, plain.as_mut_ptr(), output.cbData as usize);
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(plain)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrips_audit_text() {
        let sealed = seal_text("KMARUDA\\ivanov@HELP-01 | search | OK | WS01").expect("seal");
        assert!(sealed.starts_with(ENCRYPTED_PREFIX));
        assert!(!sealed.contains("ivanov"));
        assert!(!sealed.contains("WS01"));

        let opened = open_text(&sealed).expect("open").expect("encrypted");
        assert_eq!(&*opened, "KMARUDA\\ivanov@HELP-01 | search | OK | WS01");
    }

    #[test]
    fn plaintext_is_left_for_legacy_logs() {
        assert!(open_text("2026-10-05 13:42:07.123 +03:00 | search | OK")
            .unwrap()
            .is_none());
    }
}

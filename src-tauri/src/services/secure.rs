//! Шифрование локальных данных приложения.
//!
//! Конфигурация и журнал аудита содержат LDAP-адрес, имена компьютеров,
//! учётные записи и историю операций с паролями. На Windows строки журнала
//! и JSON конфигурации шифруются DPAPI в контексте текущего пользователя:
//! файл нельзя прочитать на другой машине, под другой учётной записью или из
//! резервной копии, снятой с диска.
//!
//! На не-Windows сборках (CI/разработка) шифрование не применяется: продукт
//! поставляется для Windows, а DPAPI там недоступен.

use zeroize::Zeroizing;

use crate::error::AppError;

/// Маркер зашифрованной строки. Позволяет читать старые незашифрованные
/// журналы после обновления и отличать их от новых записей.
pub const ENCRYPTED_PREFIX: &str = "KMENC1:";

/// Дополнительная энтропия DPAPI: тот же пользователь, но другое приложение
/// не сможет расшифровать журнал, даже если получит файл.
#[cfg(windows)]
const ENTROPY: &[u8] = b"KMAruda LAPS audit v1";

/// Шифрует строку журнала. На Windows - DPAPI + base64; на остальных
/// платформах возвращает исходную строку (там DPAPI нет).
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

/// Расшифровывает строку журнала. `Ok(None)` - строка не зашифрована
/// ( legacy-формат); ошибка - повреждённый или чужой шифротекст.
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
        // `plain.to_vec()` оставлял бы незатёртую копию открытого текста;
        // проверяем UTF-8 по самому Zeroizing-буферу и не печатаем байты в ошибке.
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
fn protect(data: &[u8]) -> Result<Vec<u8>, AppError> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let len = u32::try_from(data.len())
        .map_err(|_| AppError::Internal("строка журнала слишком длинная".into()))?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: ENTROPY.len() as u32,
        pbData: ENTROPY.as_ptr() as *mut u8,
    };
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
        let sealed = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(sealed)
    }
}

#[cfg(windows)]
fn unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, AppError> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let len = u32::try_from(data.len())
        .map_err(|_| AppError::Audit("шифротекст журнала слишком длинный".into()))?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: ENTROPY.len() as u32,
        pbData: ENTROPY.as_ptr() as *mut u8,
    };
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
        let plain = Zeroizing::new(
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec(),
        );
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

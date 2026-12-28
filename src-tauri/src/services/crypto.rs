//! Portable embedded encryption for local file containers.
//!
//! DPAPI in [`crate::services::secure`] ties ciphertext to the current
//! Windows user, so a file cannot be moved to another machine or account.
//! This module adds a self-contained envelope that travels with a wrapped
//! master key:
//!
//! * Container layout: `KMLAPS1` magic || 12-byte nonce || AES-256-GCM
//!   ciphertext (includes the 16-byte GCM tag). The whole container is
//!   capped at 1 MiB on both seal and open.
//! * Master key: 32 bytes from the OS CSPRNG, wrapped with DPAPI
//!   (`secure::seal_key` / `secure::open_key`) and stored in a
//!   `laps-master.key` sidecar. The raw key never leaves the process and
//!   is zeroized on drop.
//! * Per-file key: SHA-256(context || master). The same context is also
//!   passed as the GCM AAD, so an envelope cannot be replayed under a
//!   different context or tampered with.

#[cfg(windows)]
use std::fs;
#[cfg(windows)]
use std::io::Write;
use std::path::Path;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::AppError;
#[cfg(windows)]
use crate::services::secure;

/// Sidecar file that holds the DPAPI-wrapped master key.
#[cfg(windows)]
pub const KEY_FILE_NAME: &str = "laps-master.key";

/// Magic prefix of an encrypted container.
const MAGIC: &[u8] = b"KMLAPS1";
/// AES-GCM nonce length in bytes.
const NONCE_LEN: usize = 12;
/// GCM tag length in bytes (appended to the ciphertext by the cipher).
const TAG_LEN: usize = 16;
/// Hard cap of the whole container on disk.
const MAX_CONTAINER: usize = 1_048_576;
/// Largest plaintext that still fits into [`MAX_CONTAINER`].
const MAX_PLAIN: usize = MAX_CONTAINER - MAGIC.len() - NONCE_LEN - TAG_LEN;
/// Master key length in bytes (AES-256).
const MASTER_KEY_LEN: usize = 32;

/// Derives the per-file key: SHA-256(context || master).
fn derive_key(context: &[u8], master: &[u8]) -> [u8; MASTER_KEY_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(context);
    hasher.update(master);
    let digest = hasher.finalize();

    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&digest);
    key
}

/// Seals plaintext into a `KMLAPS1` container: magic || nonce || AES-256-GCM
/// ciphertext (with tag). The context is also bound as the GCM AAD.
pub fn seal_bytes(plain: &[u8], context: &[u8], master: &[u8]) -> Result<Vec<u8>, AppError> {
    if plain.len() > MAX_PLAIN {
        return Err(AppError::Crypto(format!(
            "контейнер превышает лимит {} байт",
            MAX_CONTAINER
        )));
    }

    let key = Zeroizing::new(derive_key(context, master));
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|e| AppError::Crypto(format!("AES: {e}")))?;

    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| AppError::Crypto(format!("CSPRNG: {e}")))?;

    let cipher_text = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: context,
            },
        )
        .map_err(|e| AppError::Crypto(format!("AES-GCM: {e}")))?;

    let mut container = Vec::with_capacity(MAGIC.len() + NONCE_LEN + cipher_text.len());
    container.extend_from_slice(MAGIC);
    container.extend_from_slice(&nonce);
    container.extend_from_slice(&cipher_text);
    Ok(container)
}

/// Opens a `KMLAPS1` container produced by [`seal_bytes`] and returns the
/// decrypted plaintext.
pub fn open_bytes(
    sealed: &[u8],
    context: &[u8],
    master: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    if sealed.len() > MAX_CONTAINER {
        return Err(AppError::Crypto(format!(
            "контейнер превышает лимит {} байт",
            MAX_CONTAINER
        )));
    }
    if sealed.len() < MAGIC.len() + NONCE_LEN + TAG_LEN {
        return Err(AppError::Crypto(
            "повреждённый контейнер: недостаточная длина".into(),
        ));
    }
    if !sealed.starts_with(MAGIC) {
        return Err(AppError::Crypto(
            "повреждённый контейнер: неверная сигнатура".into(),
        ));
    }

    let (nonce, cipher_text) = sealed[MAGIC.len()..].split_at(NONCE_LEN);
    let key = Zeroizing::new(derive_key(context, master));
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|e| AppError::Crypto(format!("AES: {e}")))?;

    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: cipher_text,
                aad: context,
            },
        )
        .map_err(|_| AppError::Crypto("контейнер повреждён или зашифрован другим ключом".into()))?;

    Ok(Zeroizing::new(plain))
}

/// Loads the master key from the sidecar file, or generates and stores a new
/// one. The sidecar is written atomically; the key itself is wrapped with
/// DPAPI and bound to the current Windows user.
#[cfg(windows)]
pub fn load_or_create_master_key(dir: &Path) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let path = dir.join(KEY_FILE_NAME);
    if path.exists() {
        let sealed =
            fs::read(&path).map_err(|e| AppError::Crypto(format!("{}: {e}", path.display())))?;
        let master = secure::open_key(&sealed)?;
        if master.len() != MASTER_KEY_LEN {
            return Err(AppError::Crypto("ключ повреждён: неверная длина".into()));
        }
        return Ok(master);
    }

    let mut master = Zeroizing::new(vec![0u8; MASTER_KEY_LEN]);
    getrandom::fill(master.as_mut_slice()).map_err(|e| AppError::Crypto(format!("CSPRNG: {e}")))?;
    let sealed = secure::seal_key(&master)?;
    write_atomic(&path, &sealed)?;
    Ok(master)
}

/// Non-Windows stub: key wrapping is DPAPI-based and Windows-only.
#[cfg(not(windows))]
pub fn load_or_create_master_key(_dir: &Path) -> Result<Zeroizing<Vec<u8>>, AppError> {
    Err(AppError::Crypto(
        "управление ключом доступно только в Windows-сборке".into(),
    ))
}

/// Writes bytes atomically: temp file, sync, rename; the temp file is
/// removed if any step fails.
#[cfg(windows)]
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let result = (|| -> Result<(), AppError> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        // sync_all() before rename so a power loss cannot leave an
        // incomplete file behind the rename.
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_master() -> [u8; MASTER_KEY_LEN] {
        let mut key = [0u8; MASTER_KEY_LEN];
        getrandom::fill(&mut key).expect("CSPRNG");
        key
    }

    #[test]
    fn seal_open_roundtrip() {
        let master = test_master();
        let plain = b"secret payload".to_vec();
        let sealed = seal_bytes(&plain, b"context-a", &master).expect("seal");
        let opened = open_bytes(&sealed, b"context-a", &master).expect("open");
        assert_eq!(*opened, plain);
    }

    #[test]
    fn wrong_context_fails() {
        let master = test_master();
        let sealed = seal_bytes(b"payload", b"context-a", &master).expect("seal");
        assert!(open_bytes(&sealed, b"context-b", &master).is_err());
    }

    #[test]
    fn wrong_master_fails() {
        let sealed = seal_bytes(b"payload", b"context-a", &test_master()).expect("seal");
        assert!(open_bytes(&sealed, b"context-a", &test_master()).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let master = test_master();
        let mut sealed = seal_bytes(b"payload", b"context-a", &master).expect("seal");
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(open_bytes(&sealed, b"context-a", &master).is_err());
    }

    #[test]
    fn truncated_container_fails() {
        let master = test_master();
        let sealed = seal_bytes(b"payload", b"context-a", &master).expect("seal");
        let short = &sealed[..MAGIC.len() + NONCE_LEN + TAG_LEN - 1];
        assert!(open_bytes(short, b"context-a", &master).is_err());
    }

    #[test]
    fn bad_magic_fails() {
        let master = test_master();
        let sealed = seal_bytes(b"payload", b"context-a", &master).expect("seal");
        let mut tampered = sealed.clone();
        tampered[0] = b'X';
        assert!(open_bytes(&tampered, b"context-a", &master).is_err());
    }

    #[test]
    fn oversized_plaintext_fails() {
        let master = test_master();
        let plain = vec![0u8; MAX_PLAIN + 1];
        assert!(seal_bytes(&plain, b"context-a", &master).is_err());
    }

    #[test]
    fn derived_key_depends_on_context() {
        let master = test_master();
        assert_ne!(
            derive_key(b"context-a", &master),
            derive_key(b"context-b", &master)
        );
    }
}

#[cfg(all(test, windows))]
mod dpapi_tests {
    use super::*;

    #[test]
    fn master_key_roundtrips_through_dpapi() {
        let dir = std::env::temp_dir().join(format!("laps-crypto-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let master = load_or_create_master_key(&dir).expect("first load");
        assert_eq!(master.len(), MASTER_KEY_LEN);

        let second = load_or_create_master_key(&dir).expect("second load");
        assert_eq!(&*master, &*second);

        let _ = fs::remove_dir_all(&dir);
    }
}

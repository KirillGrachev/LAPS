//! Configuration storage: atomic write of `config.json`.
//!
//! * `config.json` is written atomically (temp file + rename), so even
//!   a power loss cannot corrupt it;
//! * credentials are never stored in the config: login is performed on
//!   every run, and the password lives only in the session process memory;
//! * a corrupted config does not crash the app: a `.corrupt` backup is
//!   made and default values are used.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::error::AppError;
use crate::services::crypto;
use crate::services::secure;

use super::model::{AppConfig, SaveConfigRequest};
use super::validate::{validate_ldap_url, validate_request};

const CONFIG_FILE: &str = "config.json";
const KMLAPS1_MAGIC: &[u8] = b"KMLAPS1";
const CONFIG_CONTEXT: &[u8] = b"kmaruda-laps/config/v1";

/// Applies the embedded managed profile to `config`, overriding all
/// organization-managed fields. Theme and language are always preserved
/// from the local user's config (never copied from the profile).
fn apply_embedded(config: &mut AppConfig) {
    if let Some(profile) = super::embedded::profile() {
        config.schema_version = profile.config.schema_version;
        config.ldap_url = profile.config.ldap_url;
        config.base_dn = profile.config.base_dn;
        config.use_start_tls = profile.config.use_start_tls;
        config.allow_invalid_tls = profile.config.allow_invalid_tls;
        config.audit_enabled = profile.config.audit_enabled;
        config.clipboard_clear_seconds = profile.config.clipboard_clear_seconds;
        config.test_mode = profile.config.test_mode;
    }
}

pub struct ConfigStore;

impl ConfigStore {
    /// Path to `config.json` inside the application data folder.
    pub fn config_path(dir: &Path) -> PathBuf {
        dir.join(CONFIG_FILE)
    }

    /// Loads the configuration. Missing file -> default values;
    /// corrupted file -> `.corrupt` backup and default values.
    pub fn load(dir: &Path) -> Result<AppConfig, AppError> {
        let path = Self::config_path(dir);
        let config = Self::load_from_disk(&path);
        Ok(config)
    }

    pub(super) fn load_from_disk(path: &Path) -> AppConfig {
        let Ok(raw_bytes) = fs::read(path) else {
            return AppConfig::default();
        };

        // Determine the format and decrypt accordingly.
        let (content, needs_migration) = if raw_bytes.starts_with(KMLAPS1_MAGIC) {
            // KMLAPS1 encrypted container.
            let dir = path.parent().unwrap_or(Path::new("."));
            let master = match crypto::load_or_create_master_key(dir) {
                Ok(key) => key,
                Err(e) => {
                    warn!(error = %e, "config.json зашифрован (KMLAPS1), но ключ недоступен");
                    return AppConfig::default();
                }
            };
            match crypto::open_bytes(&raw_bytes, CONFIG_CONTEXT, &master) {
                Ok(plain) => match std::str::from_utf8(plain.as_slice()) {
                    Ok(text) => (Zeroizing::new(text.to_string()), false),
                    Err(_) => {
                        warn!("config.json KMLAPS1 расшифрован в не-UTF-8 данные");
                        return Self::quarantine_and_default(path);
                    }
                },
                Err(e) => {
                    warn!(error = %e, "config.json KMLAPS1 не расшифрован, использую значения по умолчанию");
                    return Self::quarantine_and_default(path);
                }
            }
        } else if let Ok(text) = String::from_utf8(raw_bytes.clone()) {
            // Try legacy DPAPI first.
            match secure::open_text(&text) {
                // DPAPI-sealed config: decrypt and migrate to KMLAPS1.
                Ok(Some(decrypted)) => (decrypted, true),
                Ok(None) => (Zeroizing::new(text), true),
                Err(e) => {
                    warn!(error = %e, "config.json не расшифрован, использую значения по умолчанию");
                    return Self::quarantine_and_default(path);
                }
            }
        } else {
            // Not valid UTF-8 and not KMLAPS1 — corrupt.
            warn!("config.json содержит недопустимые данные");
            return Self::quarantine_and_default(path);
        };

        match serde_json::from_str::<AppConfig>(&content) {
            Ok(mut config) => {
                // Safe default: ldap:// always uses StartTLS, even if the
                // flag was off in an old config. The scheme may be
                // uppercase, so compare case-insensitively.
                if config.ldap_url.to_ascii_lowercase().starts_with("ldap://") {
                    config.use_start_tls = true;
                }
                // Invalid ldap_url (legacy `user:pass@host`, query/fragment)
                // is not used: the string is zeroized, the field cleared, and
                // the rest of the config kept. The URL value is not logged -
                // it may contain credentials.
                let url_reset = if config.ldap_url.trim().is_empty() {
                    false
                } else {
                    match validate_ldap_url(&config.ldap_url) {
                        Ok(_) => false,
                        Err(_) => {
                            warn!("config.json содержит невалидный ldap_url, значение сброшено");
                            config.ldap_url.zeroize();
                            config.ldap_url.clear();
                            true
                        }
                    }
                };

                // Apply embedded managed profile before any migration write.
                apply_embedded(&mut config);

                // Transparent migration: a legacy plaintext or DPAPI config is
                // immediately rewritten as KMLAPS1 so it is not left open;
                // a reset URL is rewritten via the same atomic path. A write
                // error is logged and does not crash the app.
                if needs_migration || url_reset {
                    if let Err(error) = Self::write_atomic(path, &config) {
                        warn!(%error, "не удалось перезаписать config.json");
                    }
                }
                config
            }
            Err(e) => {
                warn!(error = %e, "config.json повреждён, делаю резервную копию и использую значения по умолчанию");
                let backup = path.with_extension("json.corrupt");
                let _ = fs::rename(path, &backup);
                AppConfig::default()
            }
        }
    }

    /// Quarantines a corrupt/undecryptable file and returns default config.
    fn quarantine_and_default(path: &Path) -> AppConfig {
        let backup = path.with_extension("json.corrupt");
        let _ = fs::rename(path, &backup);
        AppConfig::default()
    }

    /// Validates and atomically saves the configuration.
    /// Returns the normalized saved configuration.
    pub fn save(dir: &Path, request: SaveConfigRequest) -> Result<AppConfig, AppError> {
        let path = Self::config_path(dir);
        let request = validate_request(request)?;

        let mut config = AppConfig {
            schema_version: crate::services::config::model::CONFIG_SCHEMA_VERSION,
            theme: request.theme,
            language: request.language,
            ldap_url: request.ldap_url,
            base_dn: request.base_dn,
            use_start_tls: request.use_start_tls,
            allow_invalid_tls: request.allow_invalid_tls,
            audit_enabled: request.audit_enabled,
            clipboard_clear_seconds: request.clipboard_clear_seconds,
            test_mode: request.test_mode,
        };

        // Apply embedded managed profile before write.
        apply_embedded(&mut config);

        Self::write_atomic(&path, &config)?;
        Ok(config)
    }

    fn write_atomic(path: &Path, config: &AppConfig) -> Result<(), AppError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = Zeroizing::new(
            serde_json::to_string_pretty(config)
                .map_err(|e| AppError::Internal(format!("сериализация конфигурации: {e}")))?,
        );

        // Seal with KMLAPS1 envelope using the master key sidecar.
        let dir = path.parent().unwrap_or(Path::new("."));
        let master = crypto::load_or_create_master_key(dir)?;
        let sealed = crypto::seal_bytes(json.as_bytes(), CONFIG_CONTEXT, &master)?;

        let tmp = path.with_extension("json.tmp");
        let result = (|| -> Result<(), AppError> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&sealed)?;
            // sync_all() before rename: data and metadata must reach disk,
            // otherwise a power loss may leave an empty/incomplete file after
            // the rename. Directory fsync is unavailable on Windows (File::open
            // on a folder gives Access denied), so only the file is synced.
            file.sync_all()?;
            fs::rename(&tmp, path)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                info!("конфигурация сохранена");
                Ok(())
            }
            Err(e) => {
                // On a write, sync or rename error, remove the temp file so
                // no garbage is left in the data folder.
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unique test directory: removed on scope exit even if the test fails
    /// with a panic (a manual `remove_dir_all` at the end of the test is
    /// skipped on panic, and directories accumulate).
    pub(crate) struct TestDir(pub(crate) PathBuf);

    impl TestDir {
        pub(crate) fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kmaruda-laps-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("создать каталог теста");
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(any(windows, feature = "embedded-config"))]
    pub(crate) fn request() -> SaveConfigRequest {
        SaveConfigRequest {
            theme: crate::services::config::Theme::Dark,
            language: crate::services::config::Language::Ru,
            ldap_url: "ldap://dc1.company.ru".into(),
            base_dn: "DC=company,DC=ru".into(),
            use_start_tls: false,
            allow_invalid_tls: false,
            audit_enabled: true,
            clipboard_clear_seconds: 30,
            test_mode: false,
        }
    }

    #[cfg(windows)]
    fn assert_effective_saved_config(saved: &AppConfig) {
        use crate::services::config::{Language, Theme};

        assert_eq!(saved.theme, Theme::Dark);
        assert_eq!(saved.language, Language::Ru);
        if let Some(profile) = super::super::embedded::profile() {
            let managed = profile.config;
            // Managed settings take precedence over the local request. The
            // interface preferences above must still remain user-specific.
            assert_eq!(saved.schema_version, managed.schema_version);
            assert_eq!(saved.ldap_url, managed.ldap_url);
            assert_eq!(saved.base_dn, managed.base_dn);
            assert_eq!(saved.use_start_tls, managed.use_start_tls);
            assert_eq!(saved.allow_invalid_tls, managed.allow_invalid_tls);
            assert_eq!(saved.audit_enabled, managed.audit_enabled);
            assert_eq!(
                saved.clipboard_clear_seconds,
                managed.clipboard_clear_seconds
            );
            assert_eq!(saved.test_mode, managed.test_mode);
        } else {
            assert_eq!(saved.ldap_url, "ldap://dc1.company.ru");
            assert_eq!(saved.base_dn, "DC=company,DC=ru");
            // ldap:// is automatically switched to StartTLS.
            assert!(saved.use_start_tls);
        }
    }

    #[test]
    #[cfg(windows)]
    fn saves_and_reloads_config_atomically() {
        let td = TestDir::new("atomic");
        let dir = &td.0;

        let saved = ConfigStore::save(dir, request()).expect("save");
        assert_effective_saved_config(&saved);

        #[cfg(windows)]
        {
            let raw = fs::read(ConfigStore::config_path(dir)).expect("raw config");
            assert!(raw.starts_with(KMLAPS1_MAGIC));
            let raw_str = String::from_utf8_lossy(&raw);
            assert!(!raw_str.contains("dc1.company.ru"));
            assert!(!raw_str.contains("DC=company"));
            if !saved.ldap_url.is_empty() {
                assert!(!raw_str.contains(saved.ldap_url.as_str()));
            }
            if !saved.base_dn.is_empty() {
                assert!(!raw_str.contains(saved.base_dn.as_str()));
            }
        }

        let loaded = ConfigStore::load(dir).expect("load");
        assert_effective_saved_config(&loaded);
        assert_eq!(loaded, saved);
    }

    #[test]
    #[cfg(windows)]
    #[cfg(not(feature = "embedded-config"))]
    /// Saving again overwrites the existing file (atomic temp+rename)
    /// instead of failing with "file exists".
    fn overwrites_existing_config() {
        let td = TestDir::new("overwrite");
        let dir = &td.0;

        ConfigStore::save(dir, request()).expect("первое сохранение");
        let mut second = request();
        second.ldap_url = "ldaps://dc2.company.ru".into();
        second.theme = crate::services::config::Theme::Light;
        ConfigStore::save(dir, second).expect("перезапись");

        let loaded = ConfigStore::load(dir).expect("load");
        assert_eq!(loaded.ldap_url, "ldaps://dc2.company.ru");
        assert_eq!(loaded.theme, crate::services::config::Theme::Light);
    }

    #[test]
    #[cfg(not(feature = "embedded-config"))]
    fn reads_legacy_plaintext_config() {
        let td = TestDir::new("plain");
        let dir = &td.0;

        let legacy = AppConfig {
            ldap_url: "ldaps://dc1.company.ru".into(),
            base_dn: "DC=company,DC=ru".into(),
            ..AppConfig::default()
        };
        fs::write(
            ConfigStore::config_path(dir),
            serde_json::to_string(&legacy).unwrap(),
        )
        .unwrap();

        let loaded = ConfigStore::load(dir).expect("load legacy");
        assert_eq!(loaded.ldap_url, "ldaps://dc1.company.ru");
        assert_eq!(loaded.base_dn, "DC=company,DC=ru");
    }

    #[test]
    fn corrupted_config_falls_back_to_defaults() {
        let td = TestDir::new("corrupt");
        let dir = &td.0;
        fs::write(dir.join(CONFIG_FILE), "{ не json").unwrap();

        let loaded = ConfigStore::load(dir).expect("load");
        assert_eq!(loaded, AppConfig::default());
        assert!(dir.join("config.json.corrupt").exists());
    }

    #[test]
    /// write_atomic removes the temp file when rename fails: rename
    /// (file -> directory) fails on Windows, so write_atomic returns
    /// Err and must remove config.json.tmp.
    fn write_atomic_cleans_temp_file_on_rename_failure() {
        let td = TestDir::new("cleanup");
        let dir = &td.0;
        // config.json becomes a directory - rename(file -> dir) fails.
        fs::create_dir(ConfigStore::config_path(dir)).unwrap();

        let config = AppConfig {
            ldap_url: "ldap://dc1.company.ru".into(),
            ..AppConfig::default()
        };
        let result = ConfigStore::write_atomic(&ConfigStore::config_path(dir), &config);
        assert!(result.is_err());
        assert!(!ConfigStore::config_path(dir)
            .join("config.json.tmp")
            .exists());
    }

    #[test]
    #[cfg(windows)]
    #[cfg(not(feature = "embedded-config"))]
    /// Legacy URL with credentials (`user:pass@host`) is not used:
    /// ldap_url is zeroized, other settings are preserved, the file is
    /// rewritten and no plaintext password remains in it.
    fn legacy_credentials_url_reset_on_load() {
        let td = TestDir::new("cred");
        let dir = &td.0;

        let legacy = AppConfig {
            ldap_url: "ldap://user:pass@dc1".into(),
            base_dn: "DC=company,DC=ru".into(),
            audit_enabled: false,
            clipboard_clear_seconds: 60,
            ..AppConfig::default()
        };
        fs::write(
            ConfigStore::config_path(dir),
            serde_json::to_string(&legacy).unwrap(),
        )
        .unwrap();

        let loaded = ConfigStore::load(dir).expect("load legacy with credentials");
        assert!(loaded.ldap_url.is_empty());
        assert_eq!(loaded.base_dn, "DC=company,DC=ru");
        assert!(!loaded.audit_enabled);
        assert_eq!(loaded.clipboard_clear_seconds, 60);

        let raw = fs::read(ConfigStore::config_path(dir)).expect("raw config");
        let raw_str = String::from_utf8_lossy(&raw);
        assert!(!raw_str.contains("user:pass"));
    }

    #[test]
    #[cfg(not(feature = "embedded-config"))]
    /// A valid URL is left untouched: saved as is, ldap://
    /// automatically enables StartTLS.
    fn valid_url_preserved_on_load() {
        let td = TestDir::new("valid");
        let dir = &td.0;

        let legacy = AppConfig {
            ldap_url: "ldap://dc1:389".into(),
            base_dn: "DC=company,DC=ru".into(),
            ..AppConfig::default()
        };
        fs::write(
            ConfigStore::config_path(dir),
            serde_json::to_string(&legacy).unwrap(),
        )
        .unwrap();

        let loaded = ConfigStore::load(dir).expect("load");
        assert_eq!(loaded.ldap_url, "ldap://dc1:389");
        assert!(loaded.use_start_tls);
        assert_eq!(loaded.base_dn, "DC=company,DC=ru");
    }

    #[test]
    #[cfg(windows)]
    #[cfg(not(feature = "embedded-config"))]
    /// A reset URL rewrites the file even if it was already encrypted:
    /// the old string is gone from the file.
    fn reset_url_rewrites_file() {
        let td = TestDir::new("rewrite");
        let dir = &td.0;

        let config = AppConfig {
            ldap_url: "ldap://user:pass@dc1".into(),
            ..AppConfig::default()
        };
        // Write as plaintext legacy so we can test migration + reset.
        fs::write(
            ConfigStore::config_path(dir),
            serde_json::to_string(&config).unwrap(),
        )
        .unwrap();

        let loaded = ConfigStore::load(dir).expect("load");
        assert!(loaded.ldap_url.is_empty());

        let raw = fs::read(ConfigStore::config_path(dir)).expect("raw config");
        let raw_str = String::from_utf8_lossy(&raw);
        assert!(!raw_str.contains("user:pass"));
        assert!(!raw_str.contains("ldap://user:pass@dc1"));
    }

    #[test]
    #[cfg(not(feature = "embedded-config"))]
    /// A whitespace-only URL is not reset: trim().is_empty() short-circuits
    /// the branch, and ensure_connection_config rejects such a value on
    /// connect.
    fn whitespace_url_not_reset_on_load() {
        let td = TestDir::new("whitespace");
        let dir = &td.0;

        let legacy = AppConfig {
            ldap_url: "   ".into(),
            base_dn: "DC=company,DC=ru".into(),
            ..AppConfig::default()
        };
        fs::write(
            ConfigStore::config_path(dir),
            serde_json::to_string(&legacy).unwrap(),
        )
        .unwrap();

        let loaded = ConfigStore::load(dir).expect("load legacy");
        assert_eq!(loaded.ldap_url, "   ");
        assert_eq!(loaded.base_dn, "DC=company,DC=ru");
    }

    #[test]
    /// KMLAPS1 roundtrip: save then load preserves all fields.
    #[cfg(windows)]
    fn kmlaps1_roundtrip() {
        let td = TestDir::new("kmlaps1-roundtrip");
        let dir = &td.0;

        let saved = ConfigStore::save(dir, request()).expect("save");
        assert_effective_saved_config(&saved);

        // Verify the file is a KMLAPS1 container.
        let raw = fs::read(ConfigStore::config_path(dir)).expect("raw");
        assert!(raw.starts_with(KMLAPS1_MAGIC));

        // Load back and verify all fields.
        let loaded = ConfigStore::load(dir).expect("load");
        assert_eq!(loaded.schema_version, saved.schema_version);
        assert_eq!(loaded.theme, saved.theme);
        assert_eq!(loaded.language, saved.language);
        assert_eq!(loaded.ldap_url, saved.ldap_url);
        assert_eq!(loaded.base_dn, saved.base_dn);
        assert_eq!(loaded.use_start_tls, saved.use_start_tls);
        assert_eq!(loaded.allow_invalid_tls, saved.allow_invalid_tls);
        assert_eq!(loaded.audit_enabled, saved.audit_enabled);
        assert_eq!(
            loaded.clipboard_clear_seconds,
            saved.clipboard_clear_seconds
        );
        assert_eq!(loaded.test_mode, saved.test_mode);
    }

    #[test]
    /// Tampered KMLAPS1 container is quarantined and defaults returned.
    #[cfg(windows)]
    fn tampered_kmlaps1_quarantined() {
        let td = TestDir::new("kmlaps1-tamper");
        let dir = &td.0;

        ConfigStore::save(dir, request()).expect("save");

        // Tamper with the ciphertext (flip a byte near the end).
        let path = ConfigStore::config_path(dir);
        let mut raw = fs::read(&path).expect("read");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&path, &raw).expect("write tampered");

        let loaded = ConfigStore::load(dir).expect("load tampered");
        assert_eq!(loaded, AppConfig::default());
        assert!(dir.join("config.json.corrupt").exists());
    }

    #[test]
    #[cfg(not(feature = "embedded-config"))]
    /// Legacy plaintext config is migrated to KMLAPS1 on load.
    #[cfg(windows)]
    fn legacy_plaintext_migrated_to_kmlaps1() {
        let td = TestDir::new("kmlaps1-migrate");
        let dir = &td.0;

        let legacy = AppConfig {
            ldap_url: "ldaps://dc1.company.ru".into(),
            base_dn: "DC=company,DC=ru".into(),
            ..AppConfig::default()
        };
        fs::write(
            ConfigStore::config_path(dir),
            serde_json::to_string(&legacy).unwrap(),
        )
        .unwrap();

        // First load triggers migration.
        let loaded = ConfigStore::load(dir).expect("load legacy");
        assert_eq!(loaded.ldap_url, "ldaps://dc1.company.ru");

        // Verify the file is now KMLAPS1.
        let raw = fs::read(ConfigStore::config_path(dir)).expect("raw after migration");
        assert!(raw.starts_with(KMLAPS1_MAGIC));

        // Second load reads the KMLAPS1 container successfully.
        let loaded2 = ConfigStore::load(dir).expect("load kmlaps1");
        assert_eq!(loaded2.ldap_url, "ldaps://dc1.company.ru");
        assert_eq!(loaded2.base_dn, "DC=company,DC=ru");
    }

    #[test]
    #[cfg(not(feature = "embedded-config"))]
    /// Legacy DPAPI config is migrated to KMLAPS1 on load.
    #[cfg(windows)]
    fn legacy_dpapi_migrated_to_kmlaps1() {
        let td = TestDir::new("kmlaps1-dpapi-migrate");
        let dir = &td.0;

        let legacy = AppConfig {
            ldap_url: "ldaps://dc1.company.ru".into(),
            base_dn: "DC=company,DC=ru".into(),
            ..AppConfig::default()
        };
        let sealed =
            secure::seal_text(&serde_json::to_string(&legacy).unwrap()).expect("dpapi seal");
        fs::write(ConfigStore::config_path(dir), sealed).unwrap();

        // First load triggers migration from DPAPI to KMLAPS1.
        let loaded = ConfigStore::load(dir).expect("load dpapi legacy");
        assert_eq!(loaded.ldap_url, "ldaps://dc1.company.ru");

        // Verify the file is now KMLAPS1 (not DPAPI).
        let raw = fs::read(ConfigStore::config_path(dir)).expect("raw after migration");
        assert!(raw.starts_with(KMLAPS1_MAGIC));

        // Second load reads the KMLAPS1 container.
        let loaded2 = ConfigStore::load(dir).expect("load kmlaps1");
        assert_eq!(loaded2.ldap_url, "ldaps://dc1.company.ru");
    }
}

#[cfg(all(test, feature = "embedded-config"))]
mod embedded_tests {
    use super::tests::{request, TestDir};
    use super::*;

    /// When the embedded feature is active, managed fields from the profile
    /// override whatever the user tries to save. Theme and language remain
    /// local (never copied from the profile).
    #[test]
    fn managed_fields_cannot_be_overridden_by_save() {
        let td = TestDir::new("embedded-override");
        let dir = &td.0;

        // Save with values that differ from the embedded profile.
        let mut req = request();
        req.ldap_url = "ldap://evil.example.com".into();
        req.base_dn = "DC=evil,DC=com".into();
        req.audit_enabled = false;
        req.clipboard_clear_seconds = 999;
        req.test_mode = true;

        let saved = ConfigStore::save(dir, req.clone()).expect("save");

        // Managed fields must come from the embedded profile, not the request.
        let profile = super::super::embedded::profile().expect("profile exists with feature");
        assert_eq!(saved.ldap_url, profile.config.ldap_url);
        assert_eq!(saved.base_dn, profile.config.base_dn);
        assert_eq!(saved.audit_enabled, profile.config.audit_enabled);
        assert_eq!(
            saved.clipboard_clear_seconds,
            profile.config.clipboard_clear_seconds
        );
        assert_eq!(saved.test_mode, profile.config.test_mode);

        // Theme and language are preserved from the local request.
        assert_eq!(saved.theme, req.theme);
        assert_eq!(saved.language, req.language);
    }

    /// On load, managed fields are enforced even if the on-disk config has
    /// different values. Theme and language stay local.
    #[test]
    fn managed_fields_enforced_on_load() {
        let td = TestDir::new("embedded-load");
        let dir = &td.0;

        // Write a legacy plaintext config with different managed values.
        let legacy = AppConfig {
            ldap_url: "ldap://rogue.example.com".into(),
            base_dn: "DC=rogue,DC=com".into(),
            audit_enabled: false,
            clipboard_clear_seconds: 1,
            test_mode: true,
            theme: crate::services::config::Theme::Light,
            language: crate::services::config::Language::En,
            ..AppConfig::default()
        };
        fs::write(
            ConfigStore::config_path(dir),
            serde_json::to_string(&legacy).unwrap(),
        )
        .unwrap();

        let loaded = ConfigStore::load(dir).expect("load");

        // Managed fields come from the embedded profile.
        let profile = super::super::embedded::profile().expect("profile exists with feature");
        assert_eq!(loaded.ldap_url, profile.config.ldap_url);
        assert_eq!(loaded.base_dn, profile.config.base_dn);
        assert_eq!(loaded.audit_enabled, profile.config.audit_enabled);
        assert_eq!(
            loaded.clipboard_clear_seconds,
            profile.config.clipboard_clear_seconds
        );
        assert_eq!(loaded.test_mode, profile.config.test_mode);

        // Theme and language are preserved from the local config.
        assert_eq!(loaded.theme, crate::services::config::Theme::Light);
        assert_eq!(loaded.language, crate::services::config::Language::En);
    }

    /// apply_embedded is a no-op when profile() returns None (feature off).
    /// This test only runs with the feature on, so we verify that calling
    /// apply_embedded with a known config produces the expected result.
    #[test]
    fn apply_embedded_overwrites_managed_fields_preserves_theme_language() {
        let mut config = AppConfig {
            ldap_url: "ldap://local".into(),
            base_dn: "DC=local".into(),
            audit_enabled: false,
            clipboard_clear_seconds: 5,
            test_mode: true,
            theme: crate::services::config::Theme::Light,
            language: crate::services::config::Language::En,
            ..AppConfig::default()
        };

        apply_embedded(&mut config);

        let profile = super::super::embedded::profile().expect("profile exists with feature");
        assert_eq!(config.ldap_url, profile.config.ldap_url);
        assert_eq!(config.base_dn, profile.config.base_dn);
        assert_eq!(config.audit_enabled, profile.config.audit_enabled);
        assert_eq!(
            config.clipboard_clear_seconds,
            profile.config.clipboard_clear_seconds
        );
        assert_eq!(config.test_mode, profile.config.test_mode);

        // Theme and language must NOT be overwritten.
        assert_eq!(config.theme, crate::services::config::Theme::Light);
        assert_eq!(config.language, crate::services::config::Language::En);
    }
}

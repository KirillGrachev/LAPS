//! Хранилище конфигурации: атомарная запись `config.json`.
//!
//! * `config.json` пишется атомарно (temp-файл + rename) - повреждение
//!   невозможно даже при обрыве питания;
//! * учётные данные в конфигурации НЕ хранятся вовсе: вход выполняется
//!   при каждом запуске, пароль живёт только в памяти сессии процесса;
//! * повреждённый конфиг не роняет приложение: делается резервная копия
//!   `.corrupt` и используются значения по умолчанию.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::error::AppError;
use crate::services::secure;

use super::model::{AppConfig, SaveConfigRequest};
use super::validate::{validate_ldap_url, validate_request};

const CONFIG_FILE: &str = "config.json";

pub struct ConfigStore;

impl ConfigStore {
    /// Путь к `config.json` внутри папки данных приложения.
    pub fn config_path(dir: &Path) -> PathBuf {
        dir.join(CONFIG_FILE)
    }

    /// Загрузка конфигурации. Отсутствующий файл → значения по умолчанию,
    /// повреждённый → бэкап `.corrupt` и значения по умолчанию.
    pub fn load(dir: &Path) -> Result<AppConfig, AppError> {
        let path = Self::config_path(dir);
        let config = Self::load_from_disk(&path);
        Ok(config)
    }

    pub(super) fn load_from_disk(path: &Path) -> AppConfig {
        let Ok(content) = fs::read_to_string(path) else {
            return AppConfig::default();
        };
        let (content, was_encrypted) = match secure::open_text(&content) {
            Ok(Some(text)) => (text, true),
            Ok(None) => (Zeroizing::new(content), false),
            Err(e) => {
                warn!(error = %e, "config.json не расшифрован, использую значения по умолчанию");
                return AppConfig::default();
            }
        };
        match serde_json::from_str::<AppConfig>(&content) {
            Ok(mut config) => {
                // Безопасное значение по умолчанию: ldap:// всегда через
                // StartTLS, даже если в старом конфиге флаг был выключен.
                // Схема может быть записана в верхнем регистре - сравниваем
                // без учёта регистра.
                if config.ldap_url.to_ascii_lowercase().starts_with("ldap://") {
                    config.use_start_tls = true;
                }
                // Невалидный ldap_url (legacy `user:pass@host`, query/fragment)
                // не используется: строка зануляется через zeroize, поле
                // очищается, остальная конфигурация сохраняется. Значение URL
                // в лог не пишется - там могут быть учётные данные.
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
                // Прозрачная миграция: старый plaintext-конфиг сразу
                // перезаписываем зашифрованным, чтобы он не оставался открытым;
                // сброшенный URL перезаписываем тем же атомарным путём.
                // Ошибку записи логируем и не роняем приложение.
                #[cfg(windows)]
                if !was_encrypted || url_reset {
                    if let Err(error) = Self::write_atomic(path, &config) {
                        warn!(%error, "не удалось перезаписать config.json");
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = was_encrypted;
                    if url_reset {
                        if let Err(error) = Self::write_atomic(path, &config) {
                            warn!(%error, "не удалось перезаписать config.json");
                        }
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

    /// Валидация и атомарное сохранение конфигурации.
    /// Возвращает нормализованную сохранённую конфигурацию.
    pub fn save(dir: &Path, request: SaveConfigRequest) -> Result<AppConfig, AppError> {
        let path = Self::config_path(dir);
        let request = validate_request(request)?;

        let config = AppConfig {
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
        let sealed = secure::seal_text(&json)?;
        let tmp = path.with_extension("json.tmp");
        let result = (|| -> Result<(), AppError> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(sealed.as_bytes())?;
            // sync_all() перед rename: данные и метаданные на диск, иначе
            // при обрыве питания rename может оставить пустой/неполный файл.
            // Fsync каталога на Windows недоступен: File::open на папке даёт
            // Access denied, поэтому синхронизируется только файл перед rename.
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
                // На ошибке записи, sync или rename удаляем временный файл,
                // чтобы не оставлять мусор в папке данных.
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Уникальный каталог для теста: удаляется при выходе из области
    /// видимости, даже если тест упал по панике (ручной `remove_dir_all`
    /// в конце теста при панике не выполняется, и каталоги накапливаются).
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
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

    fn request() -> SaveConfigRequest {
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

    #[test]
    fn saves_and_reloads_config_atomically() {
        let td = TestDir::new("atomic");
        let dir = &td.0;

        let saved = ConfigStore::save(dir, request()).expect("save");
        assert_eq!(saved.ldap_url, "ldap://dc1.company.ru");
        // ldap:// автоматически переводится на StartTLS.
        assert!(saved.use_start_tls);

        #[cfg(windows)]
        {
            let raw = fs::read_to_string(ConfigStore::config_path(dir)).expect("raw config");
            assert!(raw.starts_with(crate::services::secure::ENCRYPTED_PREFIX));
            assert!(!raw.contains("dc1.company.ru"));
            assert!(!raw.contains("DC=company"));
        }

        let loaded = ConfigStore::load(dir).expect("load");
        assert_eq!(loaded.theme, crate::services::config::Theme::Dark);
        assert_eq!(loaded.base_dn, "DC=company,DC=ru");
    }

    #[test]
    /// Повторное сохранение перезаписывает существующий файл (атомарный
    /// temp+rename), а не падает с «file exists».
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
    /// write_atomic удаляет временный файл при ошибке rename:rename
    /// (file -> directory) падает на Windows, поэтому write_atomic
    /// возвращает Err и обяз removing config.json.tmp.
    fn write_atomic_cleans_temp_file_on_rename_failure() {
        let td = TestDir::new("cleanup");
        let dir = &td.0;
        // config.json становится директорией - rename(file -> dir) fails.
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
    /// Legacy-URL с учётными данными (`user:pass@host`) не используется:
    /// ldap_url зануляется, остальные настройки сохраняются, файл
    /// перезаписывается и открытого пароля в нём не остаётся.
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

        let raw = fs::read_to_string(ConfigStore::config_path(dir)).expect("raw config");
        assert!(!raw.contains("user:pass"));
        #[cfg(windows)]
        assert!(raw.starts_with(crate::services::secure::ENCRYPTED_PREFIX));
    }

    #[test]
    /// Валидный URL не трогается: сохраняется как есть, ldap://
    /// автоматически включает StartTLS.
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
    /// Сброшенный URL перезаписывает файл даже если он уже был зашифрован:
    /// старой строки в файле нет, на Windows файл зашифрован заново.
    fn reset_url_rewrites_file() {
        let td = TestDir::new("rewrite");
        let dir = &td.0;

        let config = AppConfig {
            ldap_url: "ldap://user:pass@dc1".into(),
            ..AppConfig::default()
        };
        let sealed = crate::services::secure::seal_text(&serde_json::to_string(&config).unwrap())
            .expect("seal");
        fs::write(ConfigStore::config_path(dir), sealed).unwrap();

        let loaded = ConfigStore::load(dir).expect("load");
        assert!(loaded.ldap_url.is_empty());

        let raw = fs::read_to_string(ConfigStore::config_path(dir)).expect("raw config");
        assert!(!raw.contains("user:pass"));
        assert!(!raw.contains("ldap://user:pass@dc1"));
        #[cfg(windows)]
        assert!(raw.starts_with(crate::services::secure::ENCRYPTED_PREFIX));
    }

    #[test]
    /// URL из одних пробелов не сбрасывается: trim().is_empty() коротко
    /// замыкает ветку, а ensure_connection_config отклоняет такое значение
    /// при подключении.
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
}

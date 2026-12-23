//! Модель конфигурации: подключение к AD, интерфейс, аудит.
//!
//! Секретов в модели нет: пароль входа хранится только в памяти сессии
//! (`Zeroizing<String>`), а конфигурация - обычный JSON без учётных данных.

use serde::de::Visitor;
use serde::{Deserialize, Serialize};

/// Тема интерфейса.
///
/// Сериализация даёт строки `light` / `dark` / `system` (`camelCase`),
/// десериализация нормализует строку (trim + lowercase, неизвестное → `System`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Theme {
    Light,
    Dark,
    System,
}

/// Язык интерфейса.
///
/// Сериализация даёт строки `ru` / `en` (`camelCase`), десериализация
/// нормализует строку (trim + lowercase, неизвестное → `Ru`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Language {
    Ru,
    En,
}

impl<'de> Deserialize<'de> for Theme {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ThemeVisitor;

        impl<'de> Visitor<'de> for ThemeVisitor {
            type Value = Theme;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("строку темы интерфейса")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let normalized = value.trim().to_ascii_lowercase();
                match normalized.as_str() {
                    "light" => Ok(Theme::Light),
                    "dark" => Ok(Theme::Dark),
                    _ => Ok(Theme::System),
                }
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&value)
            }
        }

        deserializer.deserialize_string(ThemeVisitor)
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct LanguageVisitor;

        impl<'de> Visitor<'de> for LanguageVisitor {
            type Value = Language;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("строку языка интерфейса")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let normalized = value.trim().to_ascii_lowercase();
                match normalized.as_str() {
                    "en" => Ok(Language::En),
                    _ => Ok(Language::Ru),
                }
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&value)
            }
        }

        deserializer.deserialize_string(LanguageVisitor)
    }
}

pub(super) fn default_theme() -> Theme {
    Theme::System
}

pub(super) fn default_language() -> Language {
    Language::Ru
}

const fn default_true() -> bool {
    true
}

const fn default_clipboard_clear() -> u32 {
    30
}

/// Текущая версия схемы config.json.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

const fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

/// Конфигурация приложения (одна организация / один домен).
///
/// Эта структура одновременно описывает контракт фронтенда. Учётных
/// данных в ней нет by design.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    /// Версия схемы конфигурации для будущих миграций.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Тема интерфейса: `Theme` (сериализация `light`/`dark`/`system`).
    #[serde(default = "default_theme")]
    pub theme: Theme,
    /// Язык интерфейса: `Language` (сериализация `ru`/`en`).
    #[serde(default = "default_language")]
    pub language: Language,

    /// Адрес контроллера домена: `ldap://dc1.company.ru` или `ldaps://...`.
    /// Пустая строка - автообнаружение через rootDSE невозможно, потребуется
    /// заполнить (приложение не выполняет DC Locator, как PS-модуль AD).
    #[serde(default)]
    pub ldap_url: String,
    /// Корень поиска: `DC=company,DC=ru`. Пустой - берётся
    /// `defaultNamingContext` из rootDSE.
    #[serde(default)]
    pub base_dn: String,
    /// StartTLS поверх `ldap://` (порт 389 + STARTTLS).
    #[serde(default)]
    pub use_start_tls: bool,
    /// Не проверять сертификат сервера (внутренние CA с самоподписанными
    /// сертификатами). Понижает безопасность - в UI помечается как опасная.
    #[serde(default)]
    pub allow_invalid_tls: bool,
    /// Локальный журнал аудита операций с паролями LAPS.
    #[serde(default = "default_true")]
    pub audit_enabled: bool,
    /// Автоочистка буфера обмена через N секунд после копирования пароля
    /// (0 - не очищать).
    #[serde(default = "default_clipboard_clear")]
    pub clipboard_clear_seconds: u32,
    /// Тестовый режим: доменные команды (вход, поиск, ротация, журнал)
    /// обслуживаются демо-данными на стороне фронтенда, реальные запросы
    /// к Active Directory не выполняются. Конфигурация и системные команды
    /// продолжают работать как обычно.
    #[serde(default)]
    pub test_mode: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            theme: default_theme(),
            language: default_language(),
            ldap_url: String::new(),
            base_dn: String::new(),
            use_start_tls: false,
            allow_invalid_tls: false,
            audit_enabled: true,
            clipboard_clear_seconds: default_clipboard_clear(),
            test_mode: false,
        }
    }
}

/// Входные данные сохранения конфигурации (без пароля - он передаётся
/// отдельной командой `set_ldap_password`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveConfigRequest {
    #[serde(default = "default_theme")]
    pub theme: Theme,
    #[serde(default = "default_language")]
    pub language: Language,
    #[serde(default)]
    pub ldap_url: String,
    #[serde(default)]
    pub base_dn: String,
    #[serde(default)]
    pub use_start_tls: bool,
    #[serde(default)]
    pub allow_invalid_tls: bool,
    #[serde(default = "default_true")]
    pub audit_enabled: bool,
    #[serde(default = "default_clipboard_clear")]
    pub clipboard_clear_seconds: u32,
    #[serde(default)]
    pub test_mode: bool,
}

/// Результат диагностической команды «Проверить подключение».
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionTest {
    /// Время bind, мс.
    pub bind_ms: u64,
    /// `dnsHostName` из rootDSE.
    pub server_dns_name: Option<String>,
    /// `defaultNamingContext` из rootDSE - подсказка для Base DN.
    pub default_naming_context: Option<String>,
    /// Режим аутентификации, использованный при проверке:
    /// `integrated` | `account` | `anonymous`.
    pub auth_mode: String,
}

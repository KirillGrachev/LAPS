//! Configuration model: AD connection, UI, audit.
//!
//! No secrets in the model: the login password is kept only in session memory
//! (`Zeroizing<String>`), and the config is plain JSON without credentials.

use serde::de::Visitor;
use serde::{Deserialize, Serialize};

/// UI theme.
///
/// Serialization produces `light` / `dark` / `system` strings (`camelCase`);
/// deserialization normalizes the string (trim + lowercase, unknown -> `System`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Theme {
    Light,
    Dark,
    System,
}

/// UI language.
///
/// Serialization produces the lowercase ISO 639-1 code (`ru`, `en`, ...);
/// deserialization normalizes the string (trim + lowercase, unknown -> `Ru`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Language {
    Az,
    Be,
    Bg,
    Cs,
    Da,
    De,
    El,
    En,
    Es,
    Et,
    Fi,
    Fr,
    Ga,
    Hr,
    Hu,
    Hy,
    It,
    Ka,
    Kk,
    Ky,
    Lt,
    Lv,
    Mt,
    Nl,
    Pl,
    Pt,
    Ro,
    Ru,
    Sk,
    Sl,
    Sv,
    Tg,
    Tk,
    Uk,
    Uz,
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
                    "az" => Ok(Language::Az),
                    "be" => Ok(Language::Be),
                    "bg" => Ok(Language::Bg),
                    "cs" => Ok(Language::Cs),
                    "da" => Ok(Language::Da),
                    "de" => Ok(Language::De),
                    "el" => Ok(Language::El),
                    "en" => Ok(Language::En),
                    "es" => Ok(Language::Es),
                    "et" => Ok(Language::Et),
                    "fi" => Ok(Language::Fi),
                    "fr" => Ok(Language::Fr),
                    "ga" => Ok(Language::Ga),
                    "hr" => Ok(Language::Hr),
                    "hu" => Ok(Language::Hu),
                    "hy" => Ok(Language::Hy),
                    "it" => Ok(Language::It),
                    "ka" => Ok(Language::Ka),
                    "kk" => Ok(Language::Kk),
                    "ky" => Ok(Language::Ky),
                    "lt" => Ok(Language::Lt),
                    "lv" => Ok(Language::Lv),
                    "mt" => Ok(Language::Mt),
                    "nl" => Ok(Language::Nl),
                    "pl" => Ok(Language::Pl),
                    "pt" => Ok(Language::Pt),
                    "ro" => Ok(Language::Ro),
                    "ru" => Ok(Language::Ru),
                    "sk" => Ok(Language::Sk),
                    "sl" => Ok(Language::Sl),
                    "sv" => Ok(Language::Sv),
                    "tg" => Ok(Language::Tg),
                    "tk" => Ok(Language::Tk),
                    "uk" => Ok(Language::Uk),
                    "uz" => Ok(Language::Uz),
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

/// Current schema version of config.json.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

const fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

/// App configuration (one organization / one domain).
///
/// This struct doubles as the frontend contract. It holds no credentials by design.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    /// Config schema version, for future migrations.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_theme")]
    pub theme: Theme,
    #[serde(default = "default_language")]
    pub language: Language,

    /// Domain controller address: `ldap://dc1.company.ru` or `ldaps://...`.
    /// An empty string cannot be auto-discovered via rootDSE and must be filled
    /// in (the app does not run DC Locator, unlike the PS AD module).
    #[serde(default)]
    pub ldap_url: String,
    /// Search root: `DC=company,DC=ru`. Empty - taken from `defaultNamingContext`
    /// in rootDSE.
    #[serde(default)]
    pub base_dn: String,
    #[serde(default)]
    pub use_start_tls: bool,
    /// Do not verify the server certificate (internal CAs with self-signed
    /// certificates). Lowers security - marked as dangerous in the UI.
    #[serde(default)]
    pub allow_invalid_tls: bool,
    #[serde(default = "default_true")]
    pub audit_enabled: bool,
    /// Auto-clear the clipboard N seconds after copying a password
    /// (0 - never clear).
    #[serde(default = "default_clipboard_clear")]
    pub clipboard_clear_seconds: u32,
    /// Test mode: domain commands (login, search, rotation, log) are served with
    /// demo data on the frontend, and no real Active Directory queries are made.
    /// Config and system commands keep working as usual.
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

/// Config save input. Holds no credentials: the password is provided at
/// login and lives only in the session memory.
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

/// Result of the "Test connection" diagnostic command.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionTest {
    /// Bind time, ms.
    pub bind_ms: u64,
    /// `dnsHostName` from rootDSE.
    pub server_dns_name: Option<String>,
    /// `defaultNamingContext` from rootDSE - hint for Base DN.
    pub default_naming_context: Option<String>,
    /// Auth mode used during the check:
    /// `integrated` | `account` | `anonymous`.
    pub auth_mode: String,
}

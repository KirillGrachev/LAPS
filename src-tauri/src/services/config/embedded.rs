//! Embedded managed configuration profile (only built with the
//! `embedded-config` feature; `profile()` returns `None` otherwise).
//!
//! The payload is a rollout export written by build.rs from LAPS_EMBED_CONFIG:
//! `{"format": "kmaruda-laps/config", "profile": ..., "revision": ..., "config": {...}}`.
//! Secrets are never allowed: the LDAP bind password is entered at login and
//! must not reach the binary, so any credential-like key fails the build.

use super::AppConfig;
use serde::Serialize;

#[cfg(feature = "embedded-config")]
use serde::Deserialize;

#[cfg(any(feature = "embedded-config", test))]
#[path = "../../../profile_schema.rs"]
mod profile_schema;

#[cfg(feature = "embedded-config")]
const EMBEDDED_JSON: &str = include_str!(concat!(env!("OUT_DIR"), "/embedded-config.json"));

/// Managed rollout profile: exported settings plus rollout metadata.
#[derive(Debug, Clone)]
pub struct EmbeddedProfile {
    pub config: AppConfig,
    // Rollout metadata: surfaced to the frontend through profile_meta().
    #[cfg(feature = "embedded-config")]
    pub name: Option<String>,
    #[cfg(feature = "embedded-config")]
    pub revision: Option<u32>,
}

/// The embedded profile for managed builds, `None` for regular builds.
pub fn profile() -> Option<EmbeddedProfile> {
    #[cfg(feature = "embedded-config")]
    {
        Some(parse(EMBEDDED_JSON).expect(
            "embedded config profile must be a valid kmaruda-laps/config export without credentials",
        ))
    }
    #[cfg(not(feature = "embedded-config"))]
    {
        None
    }
}

/// Minimal rollout metadata for the frontend: the profile name and revision
/// only - never the embedded configuration contents or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmbeddedProfileInfo {
    pub profile: Option<String>,
    pub revision: Option<u32>,
}

/// The rollout metadata for managed builds, `None` for regular builds.
pub fn profile_meta() -> Option<EmbeddedProfileInfo> {
    #[cfg(feature = "embedded-config")]
    {
        profile().map(|profile| EmbeddedProfileInfo {
            profile: profile.name,
            revision: profile.revision,
        })
    }
    #[cfg(not(feature = "embedded-config"))]
    {
        None
    }
}

#[cfg(feature = "embedded-config")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmbeddedEnvelope {
    format: String,
    config: AppConfig,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    revision: Option<u32>,
}

#[cfg(feature = "embedded-config")]
fn parse(json: &str) -> Result<EmbeddedProfile, String> {
    let canonical = profile_schema::canonicalize(json).map_err(str::to_string)?;
    let envelope: EmbeddedEnvelope = serde_json::from_str(&canonical)
        .map_err(|_| "invalid canonical managed configuration".to_string())?;
    if envelope.format != "kmaruda-laps/config" {
        return Err("unexpected managed profile format".to_string());
    }
    Ok(EmbeddedProfile {
        config: envelope.config,
        name: envelope.profile,
        revision: envelope.revision,
    })
}

#[cfg(all(test, feature = "embedded-config"))]
mod tests {
    use super::parse;

    const VALID_ENVELOPE: &str = r#"{
        "format": "kmaruda-laps/config",
        "profile": "HQ",
        "revision": 3,
        "config": {
            "ldapUrl": "ldap://dc1.company.ru",
            "baseDn": "DC=company,DC=ru",
            "useStartTls": true
        }
    }"#;

    #[test]
    fn embedded_profile_parses() {
        let profile = parse(VALID_ENVELOPE).expect("valid envelope");
        assert_eq!(profile.name.as_deref(), Some("HQ"));
        assert_eq!(profile.revision, Some(3));
        assert_eq!(profile.config.ldap_url, "ldap://dc1.company.ru");
        assert_eq!(profile.config.base_dn, "DC=company,DC=ru");
        assert!(profile.config.use_start_tls);
    }

    #[test]
    fn embedded_profile_uses_defaults() {
        let profile =
            parse(r#"{"format": "kmaruda-laps/config", "config": {}}"#).expect("minimal envelope");
        assert_eq!(profile.name, None);
        assert_eq!(profile.revision, None);
        assert_eq!(
            profile.config.schema_version,
            super::super::model::CONFIG_SCHEMA_VERSION
        );
        assert!(profile.config.audit_enabled);
    }

    #[test]
    fn embedded_profile_rejects_wrong_format() {
        let error = parse(r#"{"format": "kmaruda-phonebook/config", "config": {}}"#)
            .expect_err("wrong format");
        assert!(
            error.contains("unexpected managed profile format"),
            "{error}"
        );
    }

    #[test]
    fn embedded_profile_rejects_invalid_json() {
        let error = parse("not json").expect_err("invalid JSON");
        assert!(error.contains("invalid managed profile JSON"), "{error}");
    }

    #[test]
    fn embedded_profile_rejects_missing_format() {
        let error = parse(r#"{"config": {}}"#).expect_err("missing format");
        assert!(error.contains("schema"), "{error}");
    }

    #[test]
    fn embedded_profile_rejects_missing_config() {
        let error = parse(r#"{"format": "kmaruda-laps/config"}"#).expect_err("missing config");
        assert!(error.contains("schema"), "{error}");
    }

    #[test]
    fn embedded_profile_rejects_credentials() {
        let error =
            parse(r#"{"format": "kmaruda-laps/config", "config": {"bindPassword": "hunter2"}}"#)
                .expect_err("credentials");
        assert!(error.contains("schema"), "{error}");
        assert!(!error.contains("hunter2"));
    }

    #[test]
    fn embedded_profile_rejects_nested_credentials() {
        let error = parse(
            r#"{"format": "kmaruda-laps/config", "config": {}, "extra": [{"clientSecret": "x"}]}"#,
        )
        .expect_err("nested credentials");
        assert!(error.contains("schema"), "{error}");
    }

    #[test]
    fn embedded_json_is_a_valid_profile() {
        let json: serde_json::Value =
            serde_json::from_str(super::EMBEDDED_JSON).expect("canonical embedded JSON");
        let profile = super::parse(super::EMBEDDED_JSON).expect("embedded profile");
        assert_eq!(profile.name.as_deref(), json["profile"].as_str());
        assert_eq!(profile.revision.map(u64::from), json["revision"].as_u64());
        let expected_config: super::AppConfig =
            serde_json::from_value(json["config"].clone()).expect("canonical config");
        assert_eq!(profile.config, expected_config);
    }

    #[test]
    fn profile_meta_surfaces_rollout_metadata() {
        let json: serde_json::Value =
            serde_json::from_str(super::EMBEDDED_JSON).expect("canonical embedded JSON");
        let meta = super::profile_meta().expect("profile exists with feature");
        assert_eq!(meta.profile.as_deref(), json["profile"].as_str());
        assert_eq!(meta.revision.map(u64::from), json["revision"].as_u64());
    }

    #[test]
    fn profile_meta_serializes_minimal_camel_case() {
        let meta = super::EmbeddedProfileInfo {
            profile: Some("HQ".to_string()),
            revision: Some(3),
        };
        let json = serde_json::to_value(&meta).expect("serialize");
        assert_eq!(json, serde_json::json!({ "profile": "HQ", "revision": 3 }));
    }
}

#[cfg(all(test, not(feature = "embedded-config")))]
mod tests {
    #[test]
    fn profile_is_none_without_feature() {
        assert!(super::profile().is_none());
    }

    #[test]
    fn profile_meta_is_none_without_feature() {
        assert!(super::profile_meta().is_none());
    }
}

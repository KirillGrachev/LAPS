//! Build-time allowlist for managed configuration. This module is used by
//! build.rs and the runtime parser; neither may accept arbitrary profile data.
use serde::{Deserialize, Serialize};
use url::Url;

pub(crate) const MAX_PROFILE_BYTES: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Envelope {
    format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<u32>,
    config: ManagedConfig,
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct ManagedConfig {
    schema_version: u32,
    theme: String,
    language: String,
    ldap_url: String,
    base_dn: String,
    use_start_tls: bool,
    allow_invalid_tls: bool,
    audit_enabled: bool,
    clipboard_clear_seconds: u32,
    test_mode: bool,
}

impl Default for ManagedConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            theme: "system".to_string(),
            language: "ru".to_string(),
            ldap_url: String::new(),
            base_dn: String::new(),
            use_start_tls: false,
            allow_invalid_tls: false,
            audit_enabled: true,
            clipboard_clear_seconds: 30,
            test_mode: false,
        }
    }
}

/// Validate before embedding, then serialize only the typed allowlisted fields.
/// Never return a parse error containing an untrusted key or field value.
pub(crate) fn canonicalize(json: &str) -> Result<String, &'static str> {
    if json.len() > MAX_PROFILE_BYTES {
        return Err("managed profile is too large");
    }
    let mut envelope: Envelope = serde_json::from_str(json).map_err(|_| {
        "invalid managed profile JSON or schema (unknown, duplicate or invalid field)"
    })?;
    if envelope.format != "kmaruda-laps/config" {
        return Err("unexpected managed profile format");
    }
    if envelope
        .profile
        .as_ref()
        .is_some_and(|p| p.len() > 512 || p.chars().any(char::is_control))
    {
        return Err("invalid managed profile name");
    }

    let config = &mut envelope.config;
    if config.schema_version != 1 {
        return Err("unsupported managed configuration schema version");
    }
    config.theme = config.theme.trim().to_ascii_lowercase();
    if !matches!(config.theme.as_str(), "light" | "dark" | "system") {
        return Err("invalid managed theme");
    }
    config.language = config.language.trim().to_ascii_lowercase();
    if !matches!(
        config.language.as_str(),
        "az" | "be"
            | "bg"
            | "cs"
            | "da"
            | "de"
            | "el"
            | "en"
            | "es"
            | "et"
            | "fi"
            | "fr"
            | "ga"
            | "he"
            | "hr"
            | "hu"
            | "hy"
            | "it"
            | "ka"
            | "kk"
            | "ky"
            | "lt"
            | "lv"
            | "mt"
            | "nl"
            | "pl"
            | "pt"
            | "ro"
            | "ru"
            | "sk"
            | "sl"
            | "sv"
            | "tg"
            | "tk"
            | "tr"
            | "uk"
            | "uz"
    ) {
        return Err("invalid managed language");
    }

    config.ldap_url = validate_endpoint(&config.ldap_url)?;
    if config.ldap_url.starts_with("ldap://") {
        config.use_start_tls = true;
    }
    if config.base_dn.len() > 4096 || config.base_dn.chars().any(char::is_control) {
        return Err("invalid managed Base DN");
    }
    config.base_dn = config.base_dn.trim().to_string();
    if !valid_base_dn(&config.base_dn) {
        return Err("invalid managed Base DN");
    }
    if !matches!(config.clipboard_clear_seconds, 0 | 10..=300) {
        return Err("invalid managed clipboard timeout");
    }

    serde_json::to_string(&envelope).map_err(|_| "could not serialize managed profile")
}

// Check only a basic DN shape; leave full RFC 4514 validation to LDAP.
// Preserve escaped separators such as OU=Support\\, East.
fn valid_base_dn(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let valid_rdn = |rdn: &str| {
        rdn.split_once('=')
            .is_some_and(|(key, value)| !key.trim().is_empty() && !value.trim().is_empty())
    };
    let mut escaped = false;
    let mut start = 0;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == ',' || ch == '+' {
            if !valid_rdn(&value[start..index]) {
                return false;
            }
            start = index + ch.len_utf8();
        }
    }
    !escaped && valid_rdn(&value[start..])
}

/// A managed LDAP URL names only the endpoint, not credentials or search data.
/// Base DN is a separate field. Reject userinfo including an empty '@'.
fn validate_endpoint(raw: &str) -> Result<String, &'static str> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > 2048 || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid managed LDAP endpoint");
    }
    let url = Url::parse(value).map_err(|_| "invalid managed LDAP endpoint")?;
    let authority = value
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default())
        .ok_or("invalid managed LDAP endpoint")?;
    if !matches!(url.scheme(), "ldap" | "ldaps")
        || url.host_str().is_none_or(str::is_empty)
        || authority.contains('@')
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err("invalid managed LDAP endpoint");
    }
    let host = match url.host().ok_or("invalid managed LDAP endpoint")? {
        url::Host::Ipv6(address) => format!("[{address}]"),
        other => other.to_string(),
    };
    let port = url
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    Ok(format!("{}://{host}{port}", url.scheme()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_only_supported_fields_and_forces_starttls() {
        let json = r#"{"format":"kmaruda-laps/config","profile":"HQ","revision":3,"config":{"ldapUrl":"LDAP://dc.demo.test/","baseDn":"DC=demo,DC=test","language":"EN","theme":"dark"}}"#;
        let canonical = canonicalize(json).expect("known synthetic profile");
        assert!(!canonical.contains("LDAP://"));
        let value: serde_json::Value = serde_json::from_str(&canonical).unwrap();
        assert_eq!(value["config"]["ldapUrl"], "ldap://dc.demo.test");
        assert_eq!(value["config"]["useStartTls"], true);
        assert_eq!(value["config"]["language"], "en");
        assert_eq!(value["profile"], "HQ");
        assert_eq!(canonicalize(&canonical).unwrap(), canonical);
    }

    #[test]
    fn minimal_profile_preserves_safe_defaults() {
        let s = canonicalize(r#"{"format":"kmaruda-laps/config","config":{}}"#).unwrap();
        let value: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(value["config"]["auditEnabled"], true);
        assert_eq!(value["config"]["allowInvalidTls"], false);
        assert_eq!(value["config"]["testMode"], false);
        assert_eq!(value["config"]["clipboardClearSeconds"], 30);
        assert_eq!(value["config"]["ldapUrl"], "");
    }

    #[test]
    fn rejects_unknown_nested_and_duplicate_fields_without_echoing_input() {
        for json in [
            r#"{"format":"kmaruda-laps/config","config":{"bindPassword":"SYNTHETIC_MARKER"}}"#,
            r#"{"format":"kmaruda-laps/config","config":{"SYNTHETIC_MARKER":"ignored"}}"#,
            r#"{"format":"kmaruda-laps/config","config":{},"extra":[{"clientSecret":"SYNTHETIC_MARKER"}]}"#,
            r#"{"format":"kmaruda-laps/config","config":{"ldapUrl":"SYNTHETIC_MARKER","ldapUrl":"ldaps://dc.demo.test"}}"#,
            r#"{"format":"kmaruda-laps/config","config":{"theme":{"SYNTHETIC_MARKER":1}}}"#,
            r#"{"format":"kmaruda-laps/config","config":{"auditEnabled":null}}"#,
            r#"{"format":"kmaruda-laps/config","config":{},"format":"SYNTHETIC_MARKER"}"#,
        ] {
            let error = canonicalize(json).expect_err("not an allowlisted profile");
            assert!(!error.contains("SYNTHETIC_MARKER"));
        }
    }

    #[test]
    fn rejects_credential_bearing_and_non_endpoint_urls() {
        for endpoint in [
            "ldaps://demo:SYNTHETIC_MARKER@dc.demo.test",
            "ldap://@dc.demo.test",
            "ldaps://dc.demo.test/path",
            "ldaps://dc.demo.test?token=SYNTHETIC_MARKER",
            "ldaps://dc.demo.test#fragment",
            "https://dc.demo.test",
            "ldap://",
        ] {
            let json =
                serde_json::json!({"format":"kmaruda-laps/config","config":{"ldapUrl":endpoint}});
            let error = canonicalize(&json.to_string()).expect_err("not an LDAP endpoint");
            assert!(!error.contains("SYNTHETIC_MARKER"));
        }
        let json = r#"{"format":"kmaruda-laps/config","config":{"ldapUrl":"ldaps://[::1]:636/"}}"#;
        assert!(canonicalize(json).unwrap().contains("ldaps://[::1]:636"));
    }

    #[test]
    fn permits_escaped_dn_separators() {
        assert!(valid_base_dn(r"OU=Support\, East,DC=demo,DC=test"));
        assert!(valid_base_dn("CN=Alex+UID=42,DC=demo,DC=test"));
        assert!(!valid_base_dn("OU=Support,broken"));
    }

    #[test]
    fn rejects_bad_envelope_and_limits() {
        for json in [
            "not JSON",
            r#"{"config":{}}"#,
            r#"{"format":"kmaruda-laps/config"}"#,
            r#"{"format":"wrong","config":{}}"#,
            r#"{"format":"kmaruda-laps/config","config":{"schemaVersion":2}}"#,
            r#"{"format":"kmaruda-laps/config","config":{"baseDn":"bad"}}"#,
            r#"{"format":"kmaruda-laps/config","config":{"clipboardClearSeconds":1}}"#,
        ] {
            assert!(canonicalize(json).is_err());
        }
        assert!(canonicalize(&" ".repeat(MAX_PROFILE_BYTES + 1)).is_err());
    }
}

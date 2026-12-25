//! Native LDAP client built on `ldap3` (tokio): Active Directory queries
//! are issued directly from Rust - no PowerShell, RSAT or LAPS module.
//!
//! Features:
//! * StartTLS and LDAPS, optionally without certificate validation
//!   (internal CA);
//! * integrated authentication of the current Windows session (SASL GSSAPI/SSPI)
//!   or simple bind with a service account;
//! * timeouts: `conn_timeout` for connecting and `with_timeout` per operation;
//! * normalization of entry attributes accounting for the fact that ldap3
//!   moves values that happen to be valid UTF-8 into string attributes
//!   (relevant for binary `objectGUID` and `msLAPS-EncryptedPassword`);
//! * diagnostics of AD authentication failure codes (`data 52e` etc.).
//!
//! LAPS domain logic lives in [`crate::services::laps`]; this module is
//! only transport and raw entry parsing.

mod connect;
mod errors;
mod escape;
mod model;

pub use escape::escape_filter_value;
pub use model::{DirectoryCredentials, OPERATION_TIMEOUT};

use std::collections::HashMap;

use ldap3::{Scope, SearchEntry, SearchResult};
use serde::Serialize;
use tracing::debug;
use zeroize::Zeroize;

use crate::error::AppError;

use connect::{bind, connect};
use errors::{classify_error, classify_search_result};

/// Public wrapper for classifying transport failures (`LdapError`) -
/// for domain modules that work with `ldap3` directly.
pub fn classify_transport_error(url: &str, error: &ldap3::LdapError) -> AppError {
    classify_error(url, error)
}

/// Public wrapper for classifying the result code of an LDAP operation
/// (search/modify): rc=50 → `PermissionDenied`, rc=1+bind → `LdapAuth`, etc.
pub fn classify_result(url: &str, result: &ldap3::LdapResult) -> AppError {
    classify_search_result(url, result)
}

/// Opens a session: TCP/TLS connection plus authentication.
/// Returns the connection and bind duration in ms (for diagnostics).
pub async fn open_session(
    credentials: &DirectoryCredentials<'_>,
) -> Result<(ldap3::Ldap, u64), AppError> {
    let mut ldap = connect(credentials).await?;
    let bind_ms = bind(&mut ldap, credentials).await?;
    Ok((ldap, bind_ms))
}

/// rootDSE fields the application needs.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RootDse {
    pub server_dns_name: Option<String>,
    pub default_naming_context: Option<String>,
}

/// Reads rootDSE (empty base, scope Base). Unavailable rootDSE is not
/// fatal for search - returns an empty struct.
pub async fn read_root_dse(ldap: &mut ldap3::Ldap, url: &str) -> RootDse {
    let SearchResult(entries, result) = match ldap
        .with_timeout(OPERATION_TIMEOUT)
        .search(
            "",
            Scope::Base,
            "(objectClass=*)",
            vec!["dnsHostName", "defaultNamingContext"],
        )
        .await
    {
        Ok(value) => value,
        Err(e) => {
            debug!(error = %e, "rootDSE недоступен (не критично)");
            return RootDse::default();
        }
    };
    if result.rc != 0 {
        debug!(rc = result.rc, url, "rootDSE вернул ошибку (не критично)");
        return RootDse::default();
    }
    let mut root = RootDse::default();
    for raw in entries {
        let entry = NormalizedEntry::from_raw(raw);
        root.server_dns_name = entry.text("dnshostname");
        root.default_naming_context = entry.text("defaultnamingcontext");
    }
    root
}

/// Performs a search and checks the result code.
///
/// rc=4 (sizeLimitExceeded) means the server returned a partial answer
/// due to its own size limit: for diagnostics and targeted filters this
/// is a success and the returned entries are valid. Any other non-zero
/// code is an error.
pub async fn search(
    ldap: &mut ldap3::Ldap,
    url: &str,
    base: &str,
    scope: Scope,
    filter: &str,
    attributes: Vec<&str>,
) -> Result<Vec<NormalizedEntry>, AppError> {
    let SearchResult(entries, result) = ldap
        .with_timeout(OPERATION_TIMEOUT)
        .search(base, scope, filter, attributes)
        .await
        .map_err(|e| classify_error(url, &e))?;
    if result.rc != 0 && result.rc != 4 {
        return Err(classify_search_result(url, &result));
    }
    Ok(entries.into_iter().map(NormalizedEntry::from_raw).collect())
}

/// Directory entry with normalized (lowercased) attribute names.
///
/// AD returns attribute names in its own casing (`dNSHostName`,
/// `msLAPS-Password`), and ldap3 splits values into two maps - string and
/// binary - while a binary value that happens to be valid UTF-8 ends up
/// in the string map. `NormalizedEntry` hides these details: `text()` and
/// `binary()` look in both maps.
pub struct NormalizedEntry {
    pub dn: String,
    attrs: HashMap<String, Vec<String>>,
    bins: HashMap<String, Vec<Vec<u8>>>,
}

/// Debug output never prints attribute values: entries contain LAPS
/// secrets and a derive would print them fully, leaking into logs via
/// `{:?}`. Only the DN and attribute names are printed - they are not
/// secret and sufficient for search diagnostics.
impl std::fmt::Debug for NormalizedEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut attr_names: Vec<&str> = self.attrs.keys().map(String::as_str).collect();
        attr_names.sort_unstable();
        let mut bin_names: Vec<&str> = self.bins.keys().map(String::as_str).collect();
        bin_names.sort_unstable();
        f.debug_struct("NormalizedEntry")
            .field("dn", &self.dn)
            .field("attr_count", &self.attrs.len())
            .field("attrs", &attr_names)
            .field("bin_count", &self.bins.len())
            .field("bins", &bin_names)
            .finish()
    }
}

impl NormalizedEntry {
    pub fn from_raw(raw: ldap3::ResultEntry) -> Self {
        Self::from_search(SearchEntry::construct(raw))
    }

    /// Constructor from a parsed entry (also used in tests: `ResultEntry`
    /// is a raw BER tag that cannot be built in tests).
    pub fn from_search(entry: SearchEntry) -> Self {
        let attrs = entry
            .attrs
            .into_iter()
            .map(|(key, values)| (key.to_lowercase(), values))
            .collect();
        let bins = entry
            .bin_attrs
            .into_iter()
            .map(|(key, values)| (key.to_lowercase(), values))
            .collect();
        Self {
            dn: entry.dn,
            attrs,
            bins,
        }
    }

    /// First string value of the attribute (case-insensitive name).
    pub fn text(&self, name: &str) -> Option<String> {
        self.attrs
            .get(name)
            .and_then(|values| values.first())
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    }

    /// First string value of the attribute **without** trimming spaces.
    ///
    /// For secrets and other exact values: a password may start or end
    /// with a space, and `text()` would corrupt it.
    pub fn text_exact(&self, name: &str) -> Option<String> {
        self.attrs
            .get(name)
            .and_then(|values| values.first())
            .filter(|value| !value.is_empty())
            .cloned()
    }

    /// First binary value of the attribute. A string value that turned out
    /// to be valid UTF-8 is returned as its bytes (ldap3 quirk).
    pub fn binary(&self, name: &str) -> Option<Vec<u8>> {
        if let Some(value) = self.bins.get(name).and_then(|values| values.first()) {
            return Some(value.clone());
        }
        self.attrs
            .get(name)
            .and_then(|values| values.first())
            .map(|value| value.as_bytes().to_vec())
    }

    /// Zeroes LAPS secret attributes after the card is built: otherwise
    /// `NormalizedEntry` keeps a second copy of the password (or envelope)
    /// until the entry is destroyed.
    pub fn scrub_laps_secrets(&mut self) {
        for name in [
            "ms-mcs-admpwd",
            "mslaps-password",
            "mslaps-encryptedpassword",
        ] {
            if let Some(mut values) = self.attrs.remove(name) {
                for value in &mut values {
                    value.zeroize();
                }
            }
            if let Some(mut values) = self.bins.remove(name) {
                for value in &mut values {
                    value.zeroize();
                }
            }
        }
    }

    /// Whether the attribute is present (with any non-empty value).
    ///
    /// Covers both ldap3 stores: a binary value that happens to be valid
    /// UTF-8 is moved by the driver into string attributes - `has` checks
    /// both maps.
    pub fn has(&self, name: &str) -> bool {
        self.attrs
            .get(name)
            .is_some_and(|values| values.iter().any(|v| !v.trim().is_empty()))
            || self
                .bins
                .get(name)
                .is_some_and(|values| values.iter().any(|v| !v.is_empty()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_entry_reads_attrs_case_insensitively() {
        let raw = SearchEntry {
            dn: "CN=WS01,DC=company,DC=ru".to_string(),
            attrs: HashMap::from([
                (
                    "dNSHostName".to_string(),
                    vec!["ws01.company.ru".to_string()],
                ),
                (
                    "msLAPS-Password".to_string(),
                    vec![r#"{"n":"Administrator"}"#.to_string()],
                ),
            ]),
            bin_attrs: HashMap::from([(
                "msLAPS-EncryptedPassword".to_string(),
                vec![vec![0xDE, 0xAD, 0xBE, 0xEF]],
            )]),
        };
        let entry = NormalizedEntry::from_search(raw);
        assert_eq!(
            entry.text("dnshostname").as_deref(),
            Some("ws01.company.ru")
        );
        assert!(entry.text("mslaps-password").is_some());
        assert!(entry.has("mslaps-encryptedpassword"));
        assert!(!entry.has("ms-mcs-admpwd"));
        assert!(!entry.has("objectguid"));
    }

    #[test]
    fn text_exact_keeps_secret_whitespace() {
        let raw = SearchEntry {
            dn: "CN=WS01,DC=company,DC=ru".to_string(),
            attrs: HashMap::from([(
                "ms-mcs-admpwd".to_string(),
                vec!["  pass with spaces  ".to_string()],
            )]),
            bin_attrs: HashMap::new(),
        };
        let entry = NormalizedEntry::from_search(raw);
        // text() trims edges, the password must come back as is.
        assert_eq!(
            entry.text("ms-mcs-admpwd").as_deref(),
            Some("pass with spaces")
        );
        assert_eq!(
            entry.text_exact("ms-mcs-admpwd").as_deref(),
            Some("  pass with spaces  ")
        );
    }

    #[test]
    fn debug_never_prints_secret_values() {
        let raw = SearchEntry {
            dn: "CN=WS01,DC=company,DC=ru".to_string(),
            attrs: HashMap::from([(
                "msLAPS-Password".to_string(),
                vec!["Sup3r-Secret-Value".to_string()],
            )]),
            bin_attrs: HashMap::from([(
                "msLAPS-EncryptedPassword".to_string(),
                vec![vec![0xDE, 0xAD, 0xBE, 0xEF]],
            )]),
        };
        let entry = NormalizedEntry::from_search(raw);
        let debug = format!("{entry:?}");
        // Secret values never appear in debug output.
        assert!(!debug.contains("Sup3r-Secret-Value"));
        assert!(!debug.contains("0xDE"));
        // DN and attribute names are printed - they are not secret and needed for diagnostics.
        assert!(debug.contains("CN=WS01"));
        assert!(debug.contains("mslaps-password"));
        assert!(debug.contains("mslaps-encryptedpassword"));
    }
}

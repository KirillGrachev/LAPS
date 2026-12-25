//! Parsing of computer object LAPS attributes.
//!
//! Data sources (see `services/ldap` and MS LAPS schema reference):
//! * legacy LAPS: `ms-Mcs-AdmPwd` (password string),
//!   `ms-Mcs-AdmPwdExpirationTime` (decimal FILETIME);
//! * Windows LAPS, plain storage: `msLAPS-Password` - JSON
//!   `{"n":"Administrator","t":"1d8161b41c41cde","p":"<password>"}`
//!   (`t` - **hexadecimal** FILETIME of the update moment),
//!   `msLAPS-PasswordExpirationTime` (decimal FILETIME);
//! * Windows LAPS, encrypted storage: `msLAPS-EncryptedPassword` -
//!   MS-ADA2 2.66 envelope with a DPAPI-NG/KDS block. The header is parsed
//!   here (platform-independent, with tests), block decryption is in
//!   [`super::decrypt`] via the native Windows LAPS API (`lapsutil.dll`).

use serde::Deserialize;

use crate::services::ldap::NormalizedEntry;

use super::model::{LapsFlavor, LapsInfo};
use zeroize::Zeroizing;

use super::time;

/// LDAP attribute names.
pub const ATTR_CN: &str = "cn";
pub const ATTR_SAM_ACCOUNT_NAME: &str = "samaccountname";
pub const ATTR_DNS_HOST_NAME: &str = "dnshostname";
pub const ATTR_OPERATING_SYSTEM: &str = "operatingsystem";
pub const ATTR_LEGACY_PASSWORD: &str = "ms-mcs-admpwd";
pub const ATTR_LEGACY_EXPIRATION: &str = "ms-mcs-admpwdexpirationtime";
pub const ATTR_WIN_PASSWORD: &str = "mslaps-password";
pub const ATTR_WIN_EXPIRATION: &str = "mslaps-passwordexpirationtime";
pub const ATTR_WIN_ENCRYPTED: &str = "mslaps-encryptedpassword";

/// Full list of attributes requested in the search query.
///
/// `msLAPS-EncryptedPassword` is requested only for presence detection -
/// the value (binary blob) is never exposed externally and never appears in logs.
pub const COMPUTER_ATTRIBUTES: &[&str] = &[
    "cn",
    "sAMAccountName",
    "dNSHostName",
    "operatingSystem",
    "ms-Mcs-AdmPwd",
    "ms-Mcs-AdmPwdExpirationTime",
    "msLAPS-Password",
    "msLAPS-PasswordExpirationTime",
    "msLAPS-EncryptedPassword",
];

/// JSON content of `msLAPS-Password` (documented fields `n`/`t`/`p`).
///
/// "Long" field names are also accepted - some third-party agents and
/// early builds wrote `{"Password":...,"TimeStamp":...}`; the parser
/// tolerates both formats.
#[derive(Debug, Deserialize)]
struct WindowsLapsJson {
    #[serde(default, alias = "AccountName")]
    n: Option<String>,
    #[serde(default)]
    t: Option<String>,
    #[serde(default, alias = "Password")]
    p: Option<String>,
    #[serde(default, alias = "TimeStamp")]
    timestamp: Option<String>,
}

/// Plain Windows LAPS password data.
pub struct WindowsPlainPassword {
    pub account_name: Option<String>,
    pub password: Zeroizing<String>,
    /// FILETIME of the password update moment (field `t`).
    pub updated_at: Option<i64>,
}

/// Header length of the `msLAPS-EncryptedPassword` value (MS-ADA2 2.66):
/// 8 bytes FILETIME + 4 bytes blob size + 4 reserved.
pub const ENCRYPTED_ATTRIBUTE_HEADER_LEN: usize = 16;

/// Minimal plausible DPAPI-NG blob size.
const MIN_ENCRYPTED_BLOB_LEN: usize = 64;

/// Parsed `msLAPS-EncryptedPassword` value.
///
/// AD stores in the attribute not a bare DPAPI-NG blob but an envelope:
/// `PasswordUpdateTimestamp (8) | EncryptedPasswordSize (4) | Reserved (4) |
/// EncryptedPassword (N)`. The documented blob offset is 16 bytes, but
/// different agents interpret `EncryptedPasswordSize` differently:
/// * blob size only (Microsoft, LAPS4Linux);
/// * blob size including the 16-byte header (seen in third-party agents
///   and exported values);
/// * size stored in the `Reserved` field at offset 12;
/// * timestamp may be zero.
///
/// Therefore the parser returns **multiple decryption candidates** instead
/// of failing on the first mismatch. This matters for compatibility:
/// `DecryptNormalMode` itself reports which variant is valid, so the user
/// never sees a false "invalid header".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedLapsBlob<'a> {
    /// FILETIME of the password write moment (if plausible).
    pub updated_at: Option<i64>,
    /// Possible DPAPI-NG blobs in priority order.
    pub candidates: Vec<&'a [u8]>,
    /// Human-readable header breakdown for diagnostics.
    pub diagnostics: String,
}

/// Parses the msLAPS-EncryptedPassword envelope and collects candidates.
///
/// `Err` only when the value is physically shorter than the header. Any
/// size/timestamp oddities become a candidate set: the decryption attempt
/// yields a precise `lapsutil` error instead of an invalid-header message.
pub fn parse_encrypted_laps_blob<'a>(raw: &'a [u8]) -> Result<EncryptedLapsBlob<'a>, String> {
    if raw.len() < ENCRYPTED_ATTRIBUTE_HEADER_LEN {
        return Err(format!(
            "некорректный заголовок msLAPS-EncryptedPassword: {} байт (нужно ≥16); первые байты: {}",
            raw.len(),
            hex_preview(raw)
        ));
    }

    let timestamp = u64::from_le_bytes(raw[0..8].try_into().expect("8 байт"));
    let size_le = u32::from_le_bytes(raw[8..12].try_into().expect("4 байта")) as usize;
    let size_alt = u32::from_le_bytes(raw[12..16].try_into().expect("4 байта")) as usize;
    let size_be = u32::from_be_bytes(raw[8..12].try_into().expect("4 байта")) as usize;
    let payload = &raw[ENCRYPTED_ATTRIBUTE_HEADER_LEN..];

    let updated_at = i64::try_from(timestamp).ok().filter(|value| *value > 0);

    let mut candidates: Vec<&[u8]> = Vec::new();
    let mut add = |candidate: &'a [u8]| {
        if candidate.len() >= MIN_ENCRYPTED_BLOB_LEN
            && !candidates
                .iter()
                .any(|existing| existing.len() == candidate.len() && *existing == candidate)
        {
            candidates.push(candidate);
        }
    };

    // Main variant: size covers the blob only.
    if size_le > 0 && size_le <= payload.len() {
        add(&payload[..size_le]);
    }
    // Size includes the 16-byte header.
    if size_le >= ENCRYPTED_ATTRIBUTE_HEADER_LEN
        && size_le - ENCRYPTED_ATTRIBUTE_HEADER_LEN <= payload.len()
    {
        add(&payload[..size_le - ENCRYPTED_ATTRIBUTE_HEADER_LEN]);
    }
    // Alternative size field (offset 12) and big-endian.
    if size_alt > 0 && size_alt <= payload.len() {
        add(&payload[..size_alt]);
    }
    if size_be > 0 && size_be <= payload.len() {
        add(&payload[..size_be]);
    }
    // Locate the real CMS/DER blob by the 0x30 signature in the first 64
    // bytes. This catches nonstandard header lengths (16/20/24 bytes) and
    // extra fields that made a fixed offset 16 yield NTE_BAD_DATA.
    for offset in 0..raw.len().min(64) {
        if raw[offset] != 0x30 {
            continue;
        }
        let rest = &raw[offset..];
        if let Some(total) = der_sequence_len(rest) {
            if total >= MIN_ENCRYPTED_BLOB_LEN && total <= rest.len() {
                add(&rest[..total]);
            }
        } else if rest.get(1) == Some(&0x80) {
            // BER indefinite-length CMS: the exact length cannot be known
            // without parsing EOC, so we hand over the whole tail from the
            // signature. Add only the SEQUENCE itself, not every 0x30 byte.
            add(rest);
        }
    }
    // Last resort: the whole tail after the header.
    add(payload);
    // Very old/third-party agents may have written a 12/8/4-byte header or
    // a bare blob: try those offsets as well.
    for offset in [12, 8, 4] {
        if let Some(rest) = raw.get(offset..) {
            add(rest);
        }
    }
    // The entire value - in case a specific API expects it in this form.
    add(raw);

    if candidates.is_empty() {
        return Err(format!(
            "некорректный заголовок msLAPS-EncryptedPassword: len={}, size8={size_le}, \
             size12={size_alt}, sizeBE={size_be}, payload={}; первые байты: {}",
            raw.len(),
            payload.len(),
            hex_preview(raw)
        ));
    }

    let candidate_sizes: Vec<usize> = candidates.iter().map(|part| part.len()).collect();
    let diagnostics = format!(
        "len={}, timestamp={}, size8={size_le}, size12={size_alt}, sizeBE={size_be}, \
         payload={}, кандидатов={}, размеры={candidate_sizes:?}, первые байты: {}",
        raw.len(),
        timestamp,
        payload.len(),
        candidates.len(),
        hex_preview(raw)
    );

    Ok(EncryptedLapsBlob {
        updated_at,
        candidates,
        diagnostics,
    })
}

/// Length of the ASN.1 SEQUENCE (CMS EnvelopedData) from the first 0x30 byte.
fn der_sequence_len(data: &[u8]) -> Option<usize> {
    if data.first() != Some(&0x30) {
        return None;
    }
    let first = *data.get(1)?;
    if first & 0x80 == 0 {
        return Some(2 + first as usize);
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || data.len() < 2 + count {
        return None;
    }
    let mut length = 0usize;
    for byte in &data[2..2 + count] {
        length = length.checked_mul(256)?.checked_add(*byte as usize)?;
    }
    length.checked_add(2 + count)
}

/// First 24 bytes of the value in hex - for diagnostics (no secrets: this
/// is ciphertext/header, not a password).
fn hex_preview(raw: &[u8]) -> String {
    raw.iter()
        .take(24)
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses the decrypted content of `msLAPS-EncryptedPassword`.
///
/// Windows LAPS writes UTF-16LE JSON (`{"n":...,"t":...,"p":...}`), but
/// some agents save UTF-8. Try UTF-16LE first, then UTF-8; BOM and trailing
/// NULs are stripped. On non-Windows builds this function is used only by
/// tests: the actual decryption call lives in the Windows module.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_windows_plain_payload(raw: &[u8]) -> Option<WindowsPlainPassword> {
    parse_windows_plain_utf16le(raw).or_else(|| {
        let text = std::str::from_utf8(raw).ok()?;
        parse_windows_plain_json(text.trim_matches(['\0', '\u{feff}']).trim())
    })
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_windows_plain_utf16le(raw: &[u8]) -> Option<WindowsPlainPassword> {
    // Odd length is almost certainly not UTF-16LE: do not risk it.
    if raw.len() < 2 || !raw.len().is_multiple_of(2) {
        return None;
    }
    let units = Zeroizing::new(
        raw.as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<u16>>(),
    );
    let text = Zeroizing::new(String::from_utf16_lossy(&units));
    parse_windows_plain_json(text.as_str().trim_matches(['\0', '\u{feff}']).trim())
}

/// Parses the JSON from `msLAPS-Password`.
///
/// Returns `None` when the JSON is invalid or contains no password - such
/// an attribute is treated as missing data (see `pick_flavor`).
/// Compatible with a decimal-form `TimeStamp`.
pub fn parse_windows_plain_json(raw: &str) -> Option<WindowsPlainPassword> {
    let parsed: WindowsLapsJson = serde_json::from_str(raw.trim()).ok()?;
    let password = Zeroizing::new(parsed.p.filter(|p| !p.is_empty())?);

    let updated_at = parsed
        .t
        .as_deref()
        .and_then(time::parse_filetime_hex)
        .or_else(|| {
            parsed.timestamp.as_deref().and_then(|value| {
                time::parse_filetime_decimal(value).or_else(|| time::parse_filetime_hex(value))
            })
        });

    Some(WindowsPlainPassword {
        account_name: parsed.n.filter(|n| !n.is_empty()),
        password,
        updated_at,
    })
}

/// Determines the storage flavor by the set of present attributes.
///
/// Priority: plain Windows LAPS > legacy > encrypted Windows LAPS. (The
/// plain new format beats migration leftovers from legacy; encrypted is
/// used only when no plain passwords exist at all.)
pub fn pick_flavor(
    windows_plain_password: Option<&WindowsPlainPassword>,
    legacy_password: Option<&str>,
    encrypted_present: bool,
) -> LapsFlavor {
    if windows_plain_password.is_some() {
        LapsFlavor::WindowsPlain
    } else if legacy_password.is_some() {
        LapsFlavor::Legacy
    } else if encrypted_present {
        LapsFlavor::WindowsEncrypted
    } else {
        LapsFlavor::None
    }
}

/// Builds [`LapsInfo`] from a directory entry.
/// Expiration: the new attribute for Windows LAPS, the old one for legacy.
/// In a mixed domain we take the one matching the chosen flavor and fall
/// back to the other. We can write the expiration into the attribute of
/// the family present on the object (reset/extend operation). The encrypted
/// password is not read natively - nothing is exposed externally.
pub fn build_laps_info(entry: &NormalizedEntry) -> LapsInfo {
    let computer_name = entry
        .text(ATTR_SAM_ACCOUNT_NAME)
        .map(|sam| sam.trim_end_matches('$').to_string())
        .or_else(|| entry.text(ATTR_CN))
        .unwrap_or_else(|| cn_from_dn(&entry.dn));

    let mut windows_plain = entry
        .text(ATTR_WIN_PASSWORD)
        .as_deref()
        .and_then(parse_windows_plain_json);
    let mut legacy_password = entry.text_exact(ATTR_LEGACY_PASSWORD).map(Zeroizing::new);
    let encrypted_present = entry.has(ATTR_WIN_ENCRYPTED);

    let flavor = pick_flavor(
        windows_plain.as_ref(),
        legacy_password.as_ref().map(|password| password.as_str()),
        encrypted_present,
    );

    let win_expiration = entry
        .text(ATTR_WIN_EXPIRATION)
        .as_deref()
        .and_then(time::parse_filetime_decimal);
    let legacy_expiration = entry
        .text(ATTR_LEGACY_EXPIRATION)
        .as_deref()
        .and_then(time::parse_filetime_decimal);
    let expiration = match flavor {
        LapsFlavor::Legacy => legacy_expiration.or(win_expiration),
        LapsFlavor::WindowsPlain | LapsFlavor::WindowsEncrypted => {
            win_expiration.or(legacy_expiration)
        }
        LapsFlavor::None => win_expiration.or(legacy_expiration),
    };

    let win_expiration_present = win_expiration.is_some();
    let legacy_expiration_present = legacy_expiration.is_some();
    let rotation_possible = win_expiration_present || legacy_expiration_present;
    // Presence flags are computed before moving secrets so we do not clone
    // the password just for diagnostics.
    let legacy_present = legacy_password.is_some() || legacy_expiration.is_some();
    let windows_plain_present = windows_plain.is_some() || win_expiration.is_some();

    // No `expect`: if the flavor↔windows_plain invariant ever breaks, the
    // card simply shows no password instead of crashing the process.
    let (password, account_name, updated_at) = match (flavor, windows_plain.take()) {
        (LapsFlavor::WindowsPlain, Some(plain)) => {
            let WindowsPlainPassword {
                account_name,
                password,
                updated_at,
            } = plain;
            (Some(password), account_name, updated_at)
        }
        (LapsFlavor::Legacy, _) => (legacy_password.take(), None, None),
        _ => (None, None, None),
    };

    LapsInfo {
        dn: entry.dn.clone(),
        computer_name,
        dns_host_name: entry.text(ATTR_DNS_HOST_NAME),
        operating_system: entry.text(ATTR_OPERATING_SYSTEM),
        flavor,
        account_name,
        password,
        updated_at: updated_at.and_then(time::filetime_to_rfc3339_local),
        expires_at: expiration.and_then(time::filetime_to_rfc3339_local),
        decrypted: false,
        decrypt_method: None,
        decrypt_error: None,
        legacy_present,
        windows_plain_present,
        encrypted_present,
        rotation_possible,
        win_expiration_present,
        legacy_expiration_present,
    }
}

/// Fallback extraction of the name from a DN (`CN=WS01,OU=...` -> `WS01`).
fn cn_from_dn(dn: &str) -> String {
    dn.split(',')
        .next()
        .and_then(|first| first.split_once('='))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_else(|| dn.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3::SearchEntry;
    use std::collections::HashMap;

    fn entry_with(attrs: Vec<(&str, &str)>) -> NormalizedEntry {
        NormalizedEntry::from_search(SearchEntry {
            dn: "CN=WS01,OU=Workstations,DC=company,DC=ru".to_string(),
            attrs: attrs
                .into_iter()
                .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
                .collect::<HashMap<_, _>>(),
            bin_attrs: HashMap::new(),
        })
    }

    #[test]
    /// Format from the MS LAPS schema reference.
    fn parses_documented_windows_laps_json() {
        let raw = r#"{"n":"Administrator","t":"1d8161b41c41cde","p":"A6a3#7%eb!57be4a4B95Z4"}"#;
        let parsed = parse_windows_plain_json(raw).expect("валидный JSON");
        assert_eq!(parsed.account_name.as_deref(), Some("Administrator"));
        assert_eq!(parsed.password.as_str(), "A6a3#7%eb!57be4a4B95Z4");
        assert_eq!(parsed.updated_at, Some(0x1d8161b41c41cde));
    }

    #[test]
    fn parses_custom_admin_account_json() {
        let raw = r#"{"n":"LocalAdmin","t":"1d978c1a2b3c4d5","p":"p@ss"}"#;
        let parsed = parse_windows_plain_json(raw).expect("валидный JSON");
        assert_eq!(parsed.account_name.as_deref(), Some("LocalAdmin"));
    }

    #[test]
    fn tolerates_long_field_names() {
        let raw = r#"{"Password":"secret123","TimeStamp":"133256448000000000"}"#;
        let parsed = parse_windows_plain_json(raw).expect("валидный JSON");
        assert_eq!(parsed.password.as_str(), "secret123");
        assert_eq!(parsed.updated_at, Some(133_256_448_000_000_000));
    }

    #[test]
    fn rejects_broken_or_empty_json() {
        assert!(parse_windows_plain_json("не json").is_none());
        assert!(parse_windows_plain_json(r#"{"n":"Administrator"}"#).is_none());
        assert!(parse_windows_plain_json(r#"{"p":""}"#).is_none());
    }

    #[test]
    fn flavor_priority_prefers_windows_plain_over_legacy() {
        let plain = WindowsPlainPassword {
            account_name: None,
            password: Zeroizing::new("new".to_string()),
            updated_at: None,
        };
        assert_eq!(
            pick_flavor(Some(&plain), Some("old"), true),
            LapsFlavor::WindowsPlain
        );
        assert_eq!(pick_flavor(None, Some("old"), true), LapsFlavor::Legacy);
        assert_eq!(pick_flavor(None, None, true), LapsFlavor::WindowsEncrypted);
        assert_eq!(pick_flavor(None, None, false), LapsFlavor::None);
    }

    #[test]
    fn builds_info_for_legacy_computer() {
        let entry = entry_with(vec![
            ("CN", "WS01"),
            ("sAMAccountName", "WS01$"),
            ("dNSHostName", "ws01.company.ru"),
            ("operatingSystem", "Windows 10 Pro"),
            ("ms-Mcs-AdmPwd", "OldP@ssw0rd"),
            ("ms-Mcs-AdmPwdExpirationTime", "133256448000000000"),
        ]);
        let info = build_laps_info(&entry);
        assert_eq!(info.computer_name, "WS01");
        assert_eq!(info.flavor, LapsFlavor::Legacy);
        assert_eq!(
            info.password.as_ref().map(|password| password.as_str()),
            Some("OldP@ssw0rd")
        );
        assert!(info.expires_at.is_some());
        assert!(info.legacy_present);
        assert!(!info.windows_plain_present);
        assert!(info.rotation_possible);
    }

    #[test]
    fn builds_info_for_windows_laps_plain_computer() {
        let entry = entry_with(vec![
            ("CN", "WS02"),
            ("sAMAccountName", "WS02$"),
            (
                "msLAPS-Password",
                r#"{"n":"Administrator","t":"1d8161b41c41cde","p":"N3wP@ss!"}"#,
            ),
            ("msLAPS-PasswordExpirationTime", "133256448000000000"),
        ]);
        let info = build_laps_info(&entry);
        assert_eq!(info.flavor, LapsFlavor::WindowsPlain);
        assert_eq!(
            info.password.as_ref().map(|password| password.as_str()),
            Some("N3wP@ss!")
        );
        assert_eq!(info.account_name.as_deref(), Some("Administrator"));
        assert!(info.updated_at.is_some());
        assert!(info.windows_plain_present);
        assert!(info.rotation_possible);
    }

    #[test]
    /// Simulate a binary encrypted password + expiration. Expiration reset
    /// is possible for the encrypted variant too: the agent generates a new
    /// password itself, so reading is not needed here.
    fn encrypted_only_computer_has_no_password() {
        let with_encrypted = NormalizedEntry::from_search(SearchEntry {
            dn: "CN=WS03,OU=Workstations,DC=company,DC=ru".to_string(),
            attrs: HashMap::from([
                ("cn".to_string(), vec!["WS03".to_string()]),
                ("sAMAccountName".to_string(), vec!["WS03$".to_string()]),
                (
                    "msLAPS-PasswordExpirationTime".to_string(),
                    vec!["133256448000000000".to_string()],
                ),
            ]),
            bin_attrs: HashMap::from([(
                "msLAPS-EncryptedPassword".to_string(),
                vec![vec![0x01, 0x02, 0x03]],
            )]),
        });
        let info = build_laps_info(&with_encrypted);
        assert_eq!(info.flavor, LapsFlavor::WindowsEncrypted);
        assert!(info.password.is_none());
        assert!(info.encrypted_present);
        assert!(info.expires_at.is_some());
        assert!(info.rotation_possible);
    }

    #[test]
    fn extracts_cn_from_dn_as_fallback() {
        assert_eq!(cn_from_dn("CN=WS01,OU=X,DC=y"), "WS01");
        assert_eq!(cn_from_dn("garbage"), "garbage");
    }

    fn encrypted_attribute(timestamp: i64, declared: u32, blob: &[u8]) -> Vec<u8> {
        let mut raw = Vec::with_capacity(16 + blob.len());
        raw.extend_from_slice(&(timestamp as u64).to_le_bytes());
        raw.extend_from_slice(&declared.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(blob);
        raw
    }

    #[test]
    /// MS-ADA2 envelope: 8 bytes time, 4 size, 4 reserved, then the blob.
    /// Blob offset is 16, not 0/4/8/12.
    fn parses_encrypted_attribute_envelope() {
        let blob = vec![0xAB; 96];
        let raw = encrypted_attribute(133_256_448_000_000_000, blob.len() as u32, &blob);
        let parsed = parse_encrypted_laps_blob(&raw).expect("конверт разобран");
        assert_eq!(parsed.updated_at, Some(133_256_448_000_000_000));
        assert_eq!(parsed.candidates[0], blob.as_slice());
        assert!(!parsed.diagnostics.is_empty());
    }

    #[test]
    /// Some agents write the size including the 16-byte header into
    /// `EncryptedPasswordSize`. Not an error: take size-16.
    fn accepts_size_including_header() {
        let blob = vec![0xAB; 96];
        let raw = encrypted_attribute(133_256_448_000_000_000, blob.len() as u32 + 16, &blob);
        let parsed = parse_encrypted_laps_blob(&raw).expect("size с заголовком");
        assert_eq!(parsed.candidates[0], blob.as_slice());
    }

    #[test]
    /// The size may sit in the offset-12 field (reserved for other agents).
    fn accepts_alternative_size_field() {
        let blob = vec![0xAB; 96];
        let mut raw = Vec::new();
        raw.extend_from_slice(&133_256_448_000_000_000u64.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes()); // size8
        raw.extend_from_slice(&(blob.len() as u32).to_le_bytes()); // size12
        raw.extend_from_slice(&blob);
        let parsed = parse_encrypted_laps_blob(&raw).expect("size12");
        assert_eq!(parsed.candidates[0], blob.as_slice());
    }

    #[test]
    /// Zero timestamp does not block decryption: the time is simply unknown.
    fn accepts_zero_timestamp() {
        let blob = vec![0xAB; 96];
        let raw = encrypted_attribute(0, blob.len() as u32, &blob);
        let parsed = parse_encrypted_laps_blob(&raw).expect("timestamp 0");
        assert!(parsed.updated_at.is_none());
        assert_eq!(parsed.candidates[0], blob.as_slice());
    }

    #[test]
    /// Odd/zero/too large size is not a rejection: the last candidate is the
    /// whole tail after the header. lapsutil gives the precise error.
    fn falls_back_to_payload_on_inconsistent_size() {
        let blob = vec![0xAB; 96];
        for declared in [0_u32, 8, 4096] {
            let raw = encrypted_attribute(133_256_448_000_000_000, declared, &blob);
            let parsed =
                parse_encrypted_laps_blob(&raw).unwrap_or_else(|e| panic!("size={declared}: {e}"));
            assert_eq!(parsed.candidates[0], blob.as_slice(), "size={declared}");
        }
    }

    #[test]
    /// Nonstandard 20-byte header: the real CMS block starts with 0x30, the
    /// DER length must compute the exact cut.
    fn finds_der_block_after_nonstandard_header() {
        let mut blob = vec![0x30, 0x82, 0x00, 0x60];
        blob.extend(std::iter::repeat_n(0xAB, 0x60)); // total = 100
        let mut raw = Vec::new();
        raw.extend_from_slice(&133_256_448_000_000_000u64.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes()); // size8 - garbage
        raw.extend_from_slice(&0u32.to_le_bytes()); // size12
        raw.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // extra 4 bytes
        raw.extend_from_slice(&blob);

        let parsed = parse_encrypted_laps_blob(&raw).expect("DER-блок найден");
        assert!(
            parsed.candidates.iter().any(|candidate| *candidate == blob),
            "кандидаты: {:?}",
            parsed
                .candidates
                .iter()
                .map(|c| c.len())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn rejects_too_short_encrypted_attribute() {
        assert!(parse_encrypted_laps_blob(&[]).is_err());
        assert!(parse_encrypted_laps_blob(&[0xAB; 15]).is_err());
    }

    #[test]
    /// The tail after the declared size (padding) is not part of the blob.
    fn encrypted_attribute_uses_declared_length() {
        let blob = vec![0xCD; 80];
        let mut raw = encrypted_attribute(133_256_448_000_000_000, 64, &blob);
        raw.extend_from_slice(&[0u8; 16]);
        let parsed = parse_encrypted_laps_blob(&raw).expect("конверт разобран");
        assert_eq!(parsed.candidates[0].len(), 64);
    }

    #[test]
    /// Decrypted payload is UTF-16LE JSON; BOM and NULs are stripped.
    fn parses_utf16le_decrypted_payload() {
        let json = r#"{"n":"Administrator","t":"1d8161b41c41cde","p":"N3wP@ss!"}"#;
        let mut raw: Vec<u8> = vec![0xFF, 0xFE];
        raw.extend(json.encode_utf16().flat_map(u16::to_le_bytes));
        raw.extend_from_slice(&[0, 0]);
        let parsed = parse_windows_plain_payload(&raw).expect("UTF-16LE JSON");
        assert_eq!(parsed.password.as_str(), "N3wP@ss!");
        assert_eq!(parsed.account_name.as_deref(), Some("Administrator"));
        assert_eq!(parsed.updated_at, Some(0x1d8161b41c41cde));
    }

    #[test]
    fn parses_utf8_decrypted_payload_as_fallback() {
        let raw = br#"{"n":"LocalAdmin","p":"utf8-secret"}"#;
        let parsed = parse_windows_plain_payload(raw).expect("UTF-8 JSON");
        assert_eq!(parsed.password.as_str(), "utf8-secret");
    }

    #[test]
    fn rejects_garbage_decrypted_payload() {
        assert!(parse_windows_plain_payload(b"").is_none());
        assert!(parse_windows_plain_payload(&[0xFF; 7]).is_none());
        assert!(parse_windows_plain_payload(b"not json").is_none());
    }
}

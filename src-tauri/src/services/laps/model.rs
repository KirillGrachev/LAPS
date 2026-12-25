//! LAPS data model: password storage flavor and search result.

use serde::Serialize;

/// Storage flavor of the local administrator password.
///
/// AD may hold several attribute sets at once (a migrating domain: the old
/// LAPS agent still writes `ms-Mcs-AdmPwd`, while Windows LAPS already writes
/// `msLAPS-Password`). See [`super::parse::pick_flavor`] for the selection
/// priority: fresh Windows LAPS outweighs legacy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LapsFlavor {
    /// Classic LAPS (2016): plaintext password in `ms-Mcs-AdmPwd`.
    Legacy,
    /// Windows LAPS (2023+), plaintext storage: JSON in `msLAPS-Password`.
    WindowsPlain,
    /// Windows LAPS, encrypted storage: only `msLAPS-EncryptedPassword`.
    /// The password is decrypted natively via DPAPI-NG/KDS
    /// (`lapsutil.dll!DecryptNormalMode`): decryption rights and a route to a
    /// domain controller are required. Without them the card is returned without a password.
    WindowsEncrypted,
    /// Computer found, but no LAPS attribute is visible: not enrolled, the
    /// password is not generated yet, or no read rights (AD silently hides
    /// attributes without permissions).
    None,
}

impl LapsFlavor {
    /// Stable identifier for the audit log.
    pub fn audit_label(&self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::WindowsPlain => "windows_plain",
            Self::WindowsEncrypted => "windows_encrypted",
            Self::None => "none",
        }
    }
}

/// Computer search result: the LAPS card for the UI.
///
/// Frontend contract (`camelCase`). `password` is absent when it cannot be
/// read by the current account (encrypted storage or empty attributes) -
/// such results are returned only alongside a typed error, but the struct
/// allows `None` for completeness.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LapsInfo {
    /// Computer object DN - the identifier for subsequent operations
    /// (expiration reset is done by DN, not by name).
    pub dn: String,
    /// Computer name (CN / sAMAccountName without `$`).
    pub computer_name: String,
    pub dns_host_name: Option<String>,
    pub operating_system: Option<String>,
    /// Detected password storage flavor.
    pub flavor: LapsFlavor,
    /// Managed local account name (from Windows LAPS JSON; for legacy it is
    /// kept in policy and unavailable from attributes).
    pub account_name: Option<String>,
    /// Local administrator password (absent for `WindowsEncrypted` / `None`).
    /// Wrapped in `Zeroizing`: the Rust copy is wiped when the card is
    /// dropped, even if the UI already received it.
    pub password: Option<zeroize::Zeroizing<String>>,
    /// Password update moment (RFC 3339, local time), if known.
    pub updated_at: Option<String>,
    /// Password expiration time (RFC 3339, local time).
    pub expires_at: Option<String>,
    /// Password obtained by decrypting `msLAPS-EncryptedPassword` via
    /// KDS/DPAPI-NG (Windows LAPS with encrypted storage).
    #[serde(default)]
    pub decrypted: bool,
    /// How the decrypted password was obtained. Currently the only path is
    /// `dpapi-ng` (native `lapsutil.dll!DecryptNormalMode`, domain KDS);
    /// the field remains for provenance transparency and future methods.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decrypt_method: Option<String>,
    /// Technical reason why the encrypted password could not be decrypted
    /// (DPAPI-NG HRESULT, corrupted envelope). Contains no secrets; the UI
    /// shows it as diagnostics, not as an operation failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decrypt_error: Option<String>,
    /// Which attribute sets are physically present on the object - for
    /// mixed/migrating domain diagnostics in the UI.
    pub legacy_present: bool,
    pub windows_plain_present: bool,
    pub encrypted_present: bool,
    /// Expiration can be changed (there is an attribute we can write for
    /// this LAPS flavor).
    pub rotation_possible: bool,
    /// Actual presence of expiration attributes - internal information for
    /// building LDAP modifications (not part of the UI contract).
    #[serde(skip)]
    pub win_expiration_present: bool,
    #[serde(skip)]
    pub legacy_expiration_present: bool,
}

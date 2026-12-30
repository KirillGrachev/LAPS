use serde::{Deserialize, Serialize};

/// The type of logged action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// Successful LAPS password read.
    Search,
    /// Read failed (not found, no rights, no data...).
    SearchFailed,
    /// Successful reset/renewal of the expiration time.
    Rotate,
    /// Reset/expiration renewal error.
    RotateFailed,
    /// The engineer copied the password to the clipboard.
    Copy,
    /// Saving the connection configuration.
    ConfigSaved,
    /// Successful app sign-in.
    Login,
    /// Sign-out (session erased from memory).
    Logout,
    /// Connection check.
    ConnectionTest,
}

impl AuditAction {
    /// Stable token for the log file and the IPC contract.
    pub fn token(&self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::SearchFailed => "search_failed",
            Self::Rotate => "rotate",
            Self::RotateFailed => "rotate_failed",
            Self::Copy => "copy",
            Self::ConfigSaved => "config_saved",
            Self::Login => "login",
            Self::Logout => "logout",
            Self::ConnectionTest => "connection_test",
        }
    }

    pub(crate) fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "search" => Self::Search,
            "search_failed" => Self::SearchFailed,
            "rotate" => Self::Rotate,
            "rotate_failed" => Self::RotateFailed,
            "copy" => Self::Copy,
            "config_saved" => Self::ConfigSaved,
            "login" => Self::Login,
            "logout" => Self::Logout,
            "connection_test" => Self::ConnectionTest,
            _ => return None,
        })
    }
}

/// Log entry (IPC contract for the table in the UI).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    /// Event moment, RFC 3339 with local offset.
    pub ts: String,
    /// Subject: `DOMAIN\user@WORKSTATION` (SSO) or the sign-in account.
    pub actor: String,
    pub action: AuditAction,
    /// Target computer (name or DN) or `-`.
    pub target: String,
    /// LAPS flavor, if defined (`legacy` / `windows_plain` / ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flavor: Option<String>,
    /// Result code: `OK` or a stable error code.
    pub code: String,
    /// Brief details (error text, reset mode). No secrets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Log page for the UI.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPage {
    /// Entries from newest to oldest.
    pub entries: Vec<AuditEvent>,
    /// Total entries in the log (for pagination).
    pub total: usize,
    /// Some media or records were unreadable; total counts readable entries only.
    pub incomplete: bool,
}

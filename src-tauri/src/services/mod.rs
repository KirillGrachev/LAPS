//! Application services: authentication, configuration, native LDAP client,
//! LAPS domain logic, audit log, embedded file encryption, WebView2 Runtime
//! pre-check.

pub mod audit;
pub mod auth;
pub(crate) mod clipboard;
pub mod config;
pub mod crypto;
pub(crate) mod diagnostics;
pub mod laps;
pub mod ldap;
pub mod secure;

/// WebView2 Runtime pre-check (Windows only): a native dialog instead of a
/// zombie window when the UI cannot be rendered at all.
#[cfg(target_os = "windows")]
pub mod webview_prereq;

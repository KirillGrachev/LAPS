# Privacy

KMAruda LAPS is a local desktop application. It has no telemetry, no analytics
and no remote service other than the Active Directory controller you configure.

## What is stored locally

| Data | Location | Contains secrets |
| --- | --- | --- |
| Configuration | `%APPDATA%\KMAruda LAPS\config.json` | No |
| Audit journal | `%APPDATA%\KMAruda LAPS\logs\audit.log` | No password fields |
| Archived journals | `%APPDATA%\KMAruda LAPS\logs\audit-*.log.gz` | No password fields |
| Application log | `%APPDATA%\KMAruda LAPS\logs\app.log.YYYY-MM-DD` | No secrets by design |
| Diagnostics bundle | `%APPDATA%\KMAruda LAPS\diagnostics-*\` | Copies the files above |
| Window state | `%APPDATA%\KMAruda LAPS\window.json` | No |
| WebView data/cache | `%LOCALAPPDATA%\KMAruda LAPS\` | Demo/test-mode data only |

The configuration holds the LDAP URL, Base DN, theme, language, TLS and audit
preferences. The audit journal holds the timestamp, action, result code,
computer name, LAPS flavour, actor (`DOMAIN\user@WORKSTATION` or the sign-in
account) and a bounded diagnostic string. LAPS passwords, sign-in passwords and
tokens are never written there.

On Windows, `config.json` and every audit journal line (live and archived) are
encrypted with DPAPI for the current Windows user before they are written. A
copied file, backup or another Windows account cannot read them. Window state
and the application log are not encrypted; release builds keep only
warnings/errors in the application log and it contains no passwords.

## What leaves the machine

Only LDAP traffic to the configured controller. The application does not call
home, does not download updates and does not send crash reports. External links
open in the default browser through a scheme allow-list (`http`, `https`,
`mailto`).

## Memory and the clipboard

The sign-in password is kept in `Zeroizing<String>` and wiped at logout and
exit. The decrypted LAPS password exists in a zeroizing Rust copy, in the IPC
payload, in React state and in the clipboard while the operator uses it. The Rust
copy is wiped when the card is dropped, but the IPC/WebView copies are outside
that guarantee. The OS may page or dump process memory; the app does not attempt
to lock pages or block debuggers. Clipboard writes and the conditional auto-clear
go through Rust, so the WebView never reads arbitrary clipboard content; a failed
cleanup is reported in the UI, and a best-effort cleanup runs when the window
closes.

## Test mode

Test mode replaces domain commands with demo data, accepts any credentials,
keeps its mock journal in local application storage and writes nothing to the
backend audit. It is visibly marked in the UI and should not be enabled on a
production workstation.

## Deletion

Remove `%APPDATA%\KMAruda LAPS` to delete the configuration, journals and the
whole audit history; remove `%LOCALAPPDATA%\KMAruda LAPS` for the WebView
profile/cache. Uninstalling the application removes the program files; the
data directories are intentionally left in place so an upgrade or reinstall
keeps the settings.

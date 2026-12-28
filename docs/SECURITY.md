# Security policy

KMAruda LAPS reads and rotates local administrator passwords stored in Active
Directory. Treat every search query, LDAP attribute, configuration file, IPC
payload and decrypted blob as sensitive: a defect can expose a machine password
or a domain credential.

## Supported versions

| Version | Supported |
| --- | --- |
| 2.3.x | Yes |
| 2.2.x | No |
| 2.1.x | No |
| 1.x (PowerShell) | No |

Security fixes land on `main` and in the next patch release. Include the commit
or release tag in a report if you are unsure whether a version is affected.

## Reporting a vulnerability

Do not open a public issue with a password, a credential, a domain name, an
internal computer name or a working exploit.

Use GitHub private vulnerability reporting:
<https://github.com/KirillGrachev/LAPS/security/advisories/new>

Please include:

- affected version, commit or installer;
- Windows build and architecture;
- the component: UI, Tauri command, LDAP client, decryption, audit, installer;
- impact and the access required (domain user, delegated support account,
  local user, local administrator);
- exact reproduction steps and the error/decrypt diagnostic;
- logs and screenshots with passwords, domain names and personal paths removed.

There is no bug bounty and no formal SLA; reports are handled on a best-effort
basis.

## Scope

In scope:

- LDAP filter or DN injection, or reading attributes of non-computer objects;
- TLS downgrade, certificate-check bypass without the explicit setting, or
  credentials sent over an unencrypted channel;
- disclosure of a LAPS password or sign-in credential through logs, the audit
  journal, error messages, IPC payloads, crash output, the clipboard or the UI;
- bypass of the session gate (`NOT_AUTHENTICATED`) or of the audit event for a
  domain operation;
- unsafe FFI in the decryption path, including DLL search-order issues;
- WebView2/CSP/capability misconfiguration that lets non-local content reach
  IPC commands;
- path traversal or unsafe deserialization of the configuration;
- privilege escalation in the NSIS installer or its hooks.

Out of scope:

- a compromised local administrator, domain controller or KDS root key;
- memory dumps, the pagefile or a debugger attached to the process;
- the clipboard after the password has been revealed; the app requests
  `WDA_EXCLUDEFROMCAPTURE` for its window, but cameras, external capture
  hardware and debuggers remain out of scope;
- denial of service from a hostile LDAP server that already controls the
  directory response;
- test mode, which is visibly marked, accepts any credentials and writes no
  backend audit.

## Security model

- **Credentials are not persisted by the application.** The sign-in password
  lives in `Zeroizing<String>` in process memory, is copied into a UTF-16 buffer
  for `LogonWithCredentials` and wiped immediately after the call. The OS may
  page or dump memory; the app does not lock pages or block debuggers.
- **AD transport is encrypted.** `ldaps://`, or StartTLS forced for `ldap://`;
  plain LDAP is rejected before a bind. Certificate verification is on by
  default. Disabling it is an explicit, warned setting and is recorded in the
  audit event as `verify_cert=false`.
- **Decryption uses the native Windows LAPS API.** `lapsutil!DecryptNormalMode`
  runs under a token created for the account entered at sign-in
  (`LogonWithCredentials`, then `LogonUser(INTERACTIVE)` if the network token is
  not sufficient), or under the current Windows account for SSO. The domain for
  a short account name is taken from the Base DN or LDAP URL before falling back
  to the Windows session. Both `flags=0` and `0x20000000` are attempted because
  the export is undocumented. For SSO, `NCryptUnprotectSecret` is a fallback; an
  explicit sign-in never falls back, so a password is not decrypted under an
  identity the operator did not choose. The API output buffer is zeroized before
  it is freed.
- **Secret copies in Rust are minimized.** The sign-in password is deserialized
  into `Zeroizing`, the LAPS password in `LapsInfo` is `Zeroizing`, and the LDAP
  attribute map is scrubbed after the card is built; the native decryption buffer
  is zeroized too. The IPC/WebView payload and clipboard copies remain outside
  that guarantee.
- **Clipboard access goes through Rust.** The WebView writes text through a
  backend command (session-gated in normal mode) and never reads arbitrary
  clipboard content: auto-clear compares the value in the backend and removes it
  only when it still holds the password; a best-effort cleanup also runs when the
  window closes. The browser preview uses an in-memory mock and never touches the
  Web Clipboard API, so WebView2 does not show clipboard permission prompts.
- **Local data is encrypted at rest.** On Windows, `config.json` and every audit
  journal line (live and archived) are protected with DPAPI in the current user's
  context before they touch disk; a stolen file, backup or another Windows
  account cannot decrypt them. Legacy plaintext journals are still read so the
  update does not lose history. The application log is operational and, in
  release builds, records only warnings/errors so it does not accumulate account
  names and DNs.
- **The window is excluded from screen capture.** On Windows 10 2004+ the app
  calls `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`, so the window does
  not appear in screenshots or screen sharing that uses the OS capture APIs.
  Cameras, external capture hardware and debuggers are still out of scope.
- **Audit is written by Rust commands**, not by the UI, for search, failures,
  rotation, copy, sign-in, sign-out, configuration and connection tests. It can
  be switched off in settings; turning it off is not itself audited. Write
  failures are logged as warnings and do not fail the operation. The journal and
  the application log live under `%APPDATA%\KMAruda LAPS\logs`; the diagnostics
  command copies them, `config.json` and `window.json` into a bundle. The journal
  is encrypted but is not tamper-evident and can be deleted.
- **No PowerShell or shell is executed.** `lapsutil.dll` is loaded by full path
  from the Windows directory; `open_external` uses an allow-list and the OS
  handler without a shell.

## Known limitations

- Windows LAPS does not document `DecryptNormalMode`/`LogonWithCredentials` as a
  public API. A Windows update, WDAC/AppLocker policy or security product may
  remove or block them; encrypted LAPS then cannot be decrypted and the card
  shows the exact diagnostic. The DLL is loaded by path, but its Authenticode
  signature is not verified by the application.
- The plaintext password is copied from the native buffer into a Rust
  `Zeroizing<String>`, then crosses IPC, lives in React state and may sit in the
  clipboard. The Rust copy and the native buffer are zeroized, but the WebView,
  IPC serialization and clipboard copies are outside that guarantee.
- DPAPI protects local data against other Windows users, offline disk access and
  backups, not against malware or a debugger running inside the same user
  session. A local administrator who can load the user's DPAPI keys or run code
  as that user can decrypt the files. The audit journal is editable and deletable
  and audit can be disabled; forward it to a SIEM if audit is a compliance
  requirement.
- The binary is not code-signed by default; verify the source/build and use your
  own certificate before enterprise distribution.
- Test mode is available in release builds, accepts any credentials, returns
  demo passwords and writes no backend audit. It is clearly marked in the UI.
- There is no re-authentication prompt before revealing a password. The window
  is excluded from screen capture with `SetWindowDisplayAffinity` on Windows 10
  2004+, but this is best-effort: cameras, external capture hardware, older
  Windows builds and code running inside the user session are not covered.
- A live-domain penetration test and an independent review have not been
  performed for this rewrite.

## Dependency audit exclusions

CI runs `cargo audit` (RustSec) and OSV Scanner against `package-lock.json` and
`src-tauri/Cargo.lock`; both fail the build on any finding except the documented
exclusions below. Exclusions are limited to advisories for crates that are
present in the lockfile but are not compiled into the Windows binary, and are
pruned as soon as the crate leaves the dependency graph.

- RUSTSEC-2026-0370 (`zvariant`), RUSTSEC-2026-0371 (`zbus_names`),
  RUSTSEC-2026-0372 (`zvariant_derive`): unmaintained with no fixed release;
  OSV reports every version affected. The crates are reached only through
  `zbus` 5.19.1, which `tauri-plugin-single-instance` and `tauri-plugin-opener`
  pull in behind `cfg(target_os = "linux")`; `cargo tree -i zbus` on a Windows
  host prints nothing, so they are absent from the Windows dependency graph.
  `tauri-plugin-single-instance` 2.5.5 is already the latest stable release.

These are recorded in `src-tauri/.cargo/audit.toml` (cargo-audit) and in
`osv-scanner.toml` (OSV Scanner, applied by `.github/workflows/osv-scanner.yml`
via `--config`). Real vulnerabilities are not excluded: they are fixed by
dependency updates. RUSTSEC-2026-0724 (`zbus` DoS, published 2026-12-26) is
fixed by `zbus` 5.19.1 and is not excluded. Verified 2026-12-28: `cargo audit`
reports 0 vulnerabilities; `glib` 0.22.11 in the lockfile is unaffected by
RUSTSEC-2024-0429 (fixed in glib 0.20.0), so no glib exception is needed.

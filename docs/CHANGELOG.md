# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.6.6]

### Security and reliability

- Reject nonexistent or ambiguous local expiration times and unavailable offset data without panicking or generating an unsafe expiration modification.
- Keep ownership of pending search and rotation operations in the shared search state. Prevent late results and stale password actions after clear, tab remount or session changes; prevent overlapping operations from leaving the interface busy. Clear only the matching clipboard lease for stale copy receipts when automatic clearing is enabled.
- Return stable LDAP error categories and known diagnostic codes instead of raw server text, distinguished names or transport details. Keep raw dependency diagnostic payloads out of application logs and record sanitized failure audit details, preserving successful business audit fields and structured connection diagnostics.

## [2.6.5]

### Security and reliability

- Migrate legacy plaintext audit rows using bounded, all-or-nothing reads and writes. Keep the existing source if migration fails or exceeds limits; append a separator after an unterminated previous row rather than merging two records.
- Replace the retained decrypted audit history with a compact ordering index containing source identities, row locators and keyed fingerprints. Wipe cold sort keys and re-read requested rows; reject stale or changed snapshots and retain bounded, incomplete-history reporting. This reduces retained plaintext, not all plaintext in process memory.

### Performance

- Across 60 synthetic benchmark runs (300 page hashes, 150 matching old/new pairs), the 300,000-row median sampled peak RSS dropped from 175.02 to 26.15 MiB for plaintext and from 175.41 to 27.05 MiB for sealed rows.
- Median cold sealed history took 51.597 s before and 52.679 s after. Observed warm page times ranged from 0.009 to 0.036 ms before and from 2.76 to 62.41 ms after: the new cache trades latency for substantially lower retained data and memory. These synthetic timings do not establish a universal speedup or real-world performance guarantee.

## [2.6.4]

### Security and reliability

- Bound diagnostic exports to one active operation, recognized files, directory and file-count limits, per-file and total byte budgets. Report incomplete exports explicitly; preserve files in their stored format and do not include unknown configuration files.
- Bound audit archive discovery to 4,096 entries and read at most 14 archives. Report incomplete inventory or history and skip retention deletion when the inventory is incomplete instead of guessing which files are safe to remove.
- Complete and synchronize rotated audit archives before publishing without replacing an existing file. Preserve the active log on publication or verification failures; a complete archive may remain if source deletion fails. These safeguards do not guarantee durability after power loss or protection from a process running as the same user.

### Performance

- A synthetic overflow inventory test classified 4,096 entries instead of retaining 40,000 paths (5.223 ms versus 55.521 ms in that run). The bounded result is deliberately incomplete, so this is not an equivalent full-history or filesystem benchmark.

## [2.6.3]

### Security and reliability

- Preserve exact LDAP password bytes and reject incomplete explicit credentials instead of silently using anonymous access; intentional anonymous diagnostics and SSPI are unchanged.
- Move clipboard secret expiry to the native backend, independent of tab navigation and audit latency. Compare the owner, lease marker, sequence and text before clearing; preserve Windows privacy formats and retry failed operations while the app runs. System clipboard failures or forced process exit cannot guarantee erasure.
- Migrate the Linux D-Bus single-instance backend and Linux/BSD opener backend to zbus 6.11.1 through pinned, documented Tauri source backports with original licenses; retain native Windows/macOS implementations. Remove obsolete advisory suppressions and scan both original vendored component identities. Correct the opener portal request and validate the opened file descriptor.

### Packaging

- Require all 41 release files, including the PDB symbol archive, alongside the 35 localized MSI files, unified English-UI MSI, multilingual NSIS, portable ZIP, npm CycloneDX SBOM and checksums.

## [2.6.2]

### Security and reliability

- Serialize configuration operations and audit refreshes; avoid stale results and duplicate requests.
- Bound audit journal reads and report incomplete data safely without repeatedly reading a damaged source.
- Reject invalid embedded managed configuration before compiling the application.
- Bind authenticated LDAP sessions to the exact effective connection policy; invalidate stale responses and clear obsolete secrets when the policy changes.
- Resolve the Windows LAPS module using the operating system's absolute system directory, with no guessed installation-path fallback.
- Update vulnerable Rust and JavaScript dependencies (including zbus, zvariant, minimatch and js-yaml).
- Run OSV scanning on pull requests as well as main. Validate release versions, exact commit checks, installer completeness and uploaded digests before publishing.

### Documentation

- Replace the README demonstration with a clean application-only preview.

## [2.6.1] - 2026-12-29

### Fixed

- The main window no longer flashes white or light on startup: the saved
  theme is cached and applied before React paints, and the single window
  reveal is gated on loaded configuration plus the first themed paint.
- The audit skeleton matches the loaded row count and the pinned row and
  line geometry, so the table no longer crawls or shifts when data
  arrives.
- The refresh icon spin rotates with a smooth requestAnimationFrame
  ease-in/ease-out and stays upright under prefers-reduced-motion.

## [2.6.0] - 2026-12-29

### Added

- LAPS configuration and window state are encrypted at rest with a KMLAPS1
  AES-256-GCM envelope and a DPAPI-wrapped master key; legacy plaintext and
  KMENC1 files are migrated automatically and corrupt data is quarantined.
- Application log lines (app.log) are sealed with DPAPI, matching the audit
  log sealing.
- Build-time embedded managed configuration: a Cargo feature and
  LAPS_EMBED_CONFIG plumbing, a profile parser that rejects embedded
  credentials, a backend overlay, a minimal profile metadata command and
  hidden AD/Security UI in managed builds, with operator documentation
  under docs/ and profiles/.

### Fixed

- The main window opens smoothly: it is revealed in a single frame once
  ready, saved bounds and maximized state are applied before the first
  paint, the fixed 250 ms delay is removed, and a failsafe reveals the root
  if readiness is never signalled.
- NSIS localization is complete: 18 languages gained BOM-less custom
  language files carrying the Tauri messages and the previously missing
  MULTIUSER_* strings; the original 35-language assets are unchanged.
- The password eye toggle keeps a stable box in both states.
- The CAPS LOCK indicator is removed from the authentication screen.
- The 35-language list no longer scrolls on hover; keyboard scrolling and
  all 35 options still work.

### Security

- The zbus RustSec advisory (RUSTSEC-2026-0724) is resolved by updating
  zbus and zbus_macros to 5.19.1; the dated audit/OSV metadata is refreshed
  and the obsolete glib ignore is removed.

### Internal

- tokio updated from 1.54.2 to 1.55.0.
- globals updated from 17.15.0 to 17.15.1.
- The google/osv-scanner-action reusable workflow is updated from 2.8.0 to
  2.8.1.

## [2.5.1] - 2026-12-27

### Fixed

- Clicking Copy no longer renders the two close (X) icons that appeared on
  the success and clipboard-clear toasts; the toast notifications themselves
  and the button's Ready state are unchanged.
- The 35-language selector no longer closes when the list is scrolled
  internally, so every language can be reached and selected; scrolling the
  page still closes the list.

### Internal

- Select tests now cover a 35-option list and both internal and page scroll
  behaviour.
- E2E coverage added for the copy Ready state without toast close buttons.

## [2.5.0] - 2026-12-27

### Added

- The application interface now supports 35 languages with native names,
  locale-aware date/time formatting and English fallback.
- All 35 application languages now have per-language MSI installers: 24 are
  produced by Tauri/WiX and 11 use committed full WXL translations. The existing
  per-language MSIs are preserved.
- A unified MSI (`..._x64_unified.msi`) contains all 35 application languages
  with an English installer UI for deployments that do not need 35 separate
  files.
- The NSIS setup now ships all 35 installer languages: the 29 standard Tauri
  languages plus Azerbaijani, Kazakh, Kyrgyz, Maltese, Tajik and Turkmen. This
  is backed by 23 committed Tauri message files (17 additional standard
  languages plus the 6 custom ones), 12 MUI overrides that supply the missing
  `MULTIUSER` strings, and a Polish override that adds the missing
  `noPermissionToCloseApp` string and the current WebView2 exit-code variable.

### Changed

- The interface language selector now offers all 35 supported languages with
  their native names instead of only Russian and English.

### Fixed

- The NSIS template was rebased on Tauri CLI 2.13.1. The CompanyName version
  resource is preserved, the maintenance header uses the correct language key,
  and the localized WebView2 and previous-version messages receive the expected
  variables.
- The desktop window appears smoothly without a white flash: it starts hidden
  and the frontend flips the reveal class after hydration, so the first paint
  fades in on the themed background (bounded fallback when the frontend never
  signals readiness; instant under `prefers-reduced-motion`).
- The audit status table renders long error codes (such as `COMPUTER_NOT_FOUND`)
  stably: the code column truncates with a tooltip and the row no longer jumps.
- The Copy action uses the correct copy glyph from the shared icon set instead
  of a lookalike stroke icon.
- The date/time picker keeps a stable position and height across month changes:
  the calendar always reserves six week rows, so the time section and apply
  button no longer shift between five- and six-week months.

## [2.4.0] - 2026-12-26

### Added

- `prefers-reduced-motion` support: with the OS "reduce motion" setting on,
  interface transitions become instant and motion/react animations skip
  movement while keeping state changes visible.
- Complete installer branding for both Windows installers: the NSIS installer
  header, sidebar and uninstaller icon, and the WiX MSI banner and dialog
  artwork now carry the PhoneBook blue-gradient theme; installer assets are
  asserted by tests.

### Changed

- Unified transition timing across the interface: shared motion tokens
  (`--motion-fast/base/slow/ease`) replace ad-hoc CSS durations; the sidebar
  drawer animates at 300 ms ease-out, dialog overlays and tab switching at
  200 ms; the toast close button no longer transitions all properties.
- LDAP and external URLs are parsed with the `url` crate: scheme, host and
  port are validated before a connection is planned, the transport
  (LDAPS/StartTLS) is resolved from the validated URL, and host extraction
  is stricter.
- Authentication is modelled as an explicit `AuthMode` enum; credentials are
  built in a single place and the active binding is logged on unbind.
- A validated `DirectoryCredentials` constructor is now used in production
  paths; LDAP URLs carrying embedded credentials are rejected.
- Theme and language are typed enums with compatible JSON; a single transport
  helper resolves the connection plan; the application log is truncated in
  one pass; Vite binds to `127.0.0.1`; the required Node engine is declared
  and installer/signing settings are hardened.
- Window state handling was refactored: one `RestorePlan` type, isolated
  restore I/O, `Result`-based recovery, pure geometry helpers, named
  constants, and normal bounds stored in application state.
- Shared state is guarded with a `RwLock`; log migration is atomic and copy
  operations refuse to follow symlinks.
- Computer DN and expiration dates are validated before service calls.
- Audit events are de-duplicated and log truncation is linear.
- The login command delegates to a dedicated login service; clipboard and
  diagnostics failures are reported explicitly.
- Dependencies updated (Tauri, React, Rust crates).

### Fixed

- Audit entries sanitize all untrusted columns and fail closed when a
  migration seal error occurs.
- Log header and body are written in a single `write_all` call, and the
  temporary log file is fsynced before it atomically replaces the live log.
- Legacy LAPS passwords keep surrounding whitespace instead of being
  silently trimmed.
- Passwords are redacted in `DirectoryCredentials` `Debug` output.
- The Windows-only `Read` import is gated behind `#[cfg(windows)]` so the
  crate builds and CI passes on non-Windows targets.
- Debug builds keep runtime data and logs isolated from production profiles.
- Frontend fixes: dialog focus retention, theme timers and popover observer
  cleanup; active index synchronization and password control accessibility;
  stale configuration refreshes are ignored and the draft ref stays in sync.

### Security

- Legacy plaintext audit logs are migrated to DPAPI at startup.
- Copied passwords stay out of Windows clipboard history and cloud sync.
- The clipboard is cleared on logout and password clones are avoided.
- LDAP entries are redacted in `Debug` output and the decrypt path is
  hardened; the secure registry is RAII-based and the DPAPI copy is
  zeroized.
- Raw errors and stack traces are hidden from the interface, the CSP is
  tightened, and a security audit was added.
- Legacy LDAP URLs are revalidated and sanitized on load; external URLs are
  normalized and validated against the allow-list.

### Documentation

- Removed the frozen 1.x PowerShell legacy documentation (`docs/legacy`) and
  its entry in the documentation index.
- Mermaid diagrams are rendered as PNG/SVG images with light and dark
  variants (opaque dark backgrounds, theme-aware switching, no overlaps).
- Corrected the Node.js requirement and release signing guidance.
- Documented the OSV scanner Linux-only exceptions with provenance in
  `docs/SECURITY.md`.

### CI

- OSV scanning is blocking and dev dependencies are audited.
- The OSV scanner configuration carries Linux-only exceptions with evidence.

### Internal

- Reused buffers in LDAP filter escaping and audit listing; deduplicated
  time and audit formats to reduce allocations.
- The audit log directory is ensured through the service; tests cover equal
  timestamps and document the Windows fsync behavior.
- Local AI working files are ignored outside the repository.
- Addressed senior review findings across LDAP, time and state modules.

## [2.3.1] - 2026-12-01

### Changed

- New installer branding at the standard NSIS sizes (150×57 header,
  164×314 sidebar); the uninstaller uses the same icon and header, and
  Start-menu/desktop shortcuts carry the application icon.
- `appDirectoriesOverride` points Tauri's app config/data/log APIs at
  `%APPDATA%\KMAruda LAPS` and the WebView profile/cache at
  `%LOCALAPPDATA%\KMAruda LAPS`; the 2.x migration now reads the legacy
  `com.kmaruda.laps` path explicitly instead of relying on `app_data_dir()`.

### Removed

- Nine unused SVG assets that were never exported by `ui/icons`.

### Documentation

- Installer header/sidebar previews in the build guide and the critical-error
  screen in troubleshooting.

## [2.3.0] - 2026-11-30

### Added

- PhoneBook-style monochrome SVG icon set (`assets/icons`, `AppIcon`) replacing
  the icon font dependency; compact settings hub with a separate Interface
  page and instant theme preview.
- Diagnostics bundle: configuration, window state, application log and audit
  journal in one folder, opened from Settings → Security.
- Daily application log (`logs\app.log.YYYY-MM-DD`) next to the audit journal; existing
  `audit.log` and its archives are moved into `logs\` on first launch.
- `schemaVersion` in `config.json` for future migrations.
- Playwright end-to-end test of the mocked browser flow (sign-in, search,
  password reveal, audit tab) and `@testing-library/react` component tests.
- `scripts/sign-windows.ps1` for Authenticode-signing the latest NSIS installer.

### Changed

- Audit appends, rotation and reads are serialized by a mutex; per-line fsync is
  replaced by a flush on window close.
- The audit tab uses server-side pages of 10 events with a stable scroll
  position; the demo journal is marked in the UI.
- Encrypted LAPS decryption reports a short summary with distinct HRESULT codes
  instead of every candidate dump (full detail stays in the application log).
- Local deadline conversion probes offsets around DST and rejects nonexistent
  and ambiguous times; the clipboard is also cleared on window close.
- Frontend dependencies: SVG icon pipeline, jsdom/testing-library and Playwright;
  `lucide-react` is no longer used. Rust adds `tracing-appender`.
- Version 2.3.0.

### Fixed

- Data-directory migration keeps the staging/fallback behaviour and now moves
  audit files into `logs\` without losing archives.
- The test-mode toggle is still audited; unchanged configuration saves skip the
  duplicate event.
- Settings autosave, saved language, late-response guards, fixed password mask
  and the case-insensitive LDAP scheme from 2.2 remain in place.

## [2.2.0] - 2026-11-26

### Added

- Native clipboard through `arboard`: the WebView no longer asks for clipboard
  permission, and auto-clear compares the value in Rust
  (`clear_clipboard_if_equals`) instead of reading arbitrary clipboard content.
- Custom window state (`window.json`): size, position and maximized state are
  restored before the window is shown; a position on a disconnected monitor is
  ignored and the window is centered.
- Data directory moved to `%APPDATA%\KMAruda LAPS`; existing 2.1 data is
  migrated once (rename, or copy into a staging directory and rename).
- Encrypted LAPS: DER scan for definite and indefinite-length CMS, diagnostics
  for every candidate and flag combination, a second `LogonUser(INTERACTIVE)`
  token for explicit sign-in, and domain inference from the Base DN or LDAP URL
  for short account names.
- Unified `text-ui-*` typography scale, a compact settings layout, native
  dependency checks before dev/build, and smoother dialogs, menus and login
  elements.

### Changed

- `chrono` is replaced by `time`; `rustix`, `url` and `tokio` are updated, and a
  RustSec audit job plus `src-tauri/.cargo/audit.toml` document the ignored
  Linux-only advisories.
- Saving an unchanged configuration no longer appends a duplicate audit record;
  the audit folder opens even when `audit.log` does not exist yet.
- `tauri-plugin-window-state` is removed in favour of the in-process store.
- DWM window transitions are disabled; the minimum window height is 680 px.
- The StartTLS switch is removed from Settings: `ldap://` always uses StartTLS,
  `ldaps://` does not need it.

### Fixed

- Local rotation deadlines around DST are resolved by round-tripping the offset;
  nonexistent and ambiguous local times are rejected instead of writing a wrong
  deadline.
- A failed data migration no longer leaves a partial data directory that blocks
  the next attempt.
- The test-mode toggle is audited again; only exact duplicate saves are skipped.
- The UI language is applied on start-up, the settings draft is not overwritten
  by its own autosave, and late search/rotation responses cannot restore a
  cleared password card.
- The audit page de-duplicates boundary rows and ignores stale responses; the
  demo journal is marked, and failed mock operations are recorded.

### Security

- Clipboard writes are session-gated; the WebView cannot read arbitrary
  clipboard content, only clear it when it still holds the copied password.
- LDAP URL schemes are case-insensitive and normalized before a connection.

## [2.1.0] - 2026-11-17

### Added

- Native LDAP transport (`ldap3`, Tokio): binds with an AD account or the
  current Windows session (SASL GSSAPI/SSPI), searches computer objects, reads
  rootDSE and modifies expiration attributes.
- Native decryption of `msLAPS-EncryptedPassword` through
  `lapsutil.dll!DecryptNormalMode`, with a token created by
  `LogonWithCredentials` for an explicit sign-in; `NCryptUnprotectSecret`
  remains an SSO fallback.
- Tolerant parsing of the MS-ADA2 2.66 envelope: several candidate layouts,
  header diagnostics in the card, no password in diagnostics.
- Backend audit journal with gzip rotation (14 archives), cross-archive
  pagination and a fixed-width human-readable format.
- Russian/English interface, light/dark/system themes, local Montserrat fonts,
  custom date-time picker and settings hub.
- Browser demo mode and a start-up WebView2 runtime preflight.
- Rust and Vitest unit suites, a no-PowerShell policy job, CodeQL, dependency
  review, OSV and Dependabot.

### Changed

- The application reads and writes LAPS entirely in-process; AD access no
  longer depends on RSAT or the `ActiveDirectory` module.
- Connection settings are validated and normalized; `ldap://` is always
  upgraded to StartTLS and the scheme is case-insensitive.
- "Reset now" writes the current FILETIME instead of deleting the attribute,
  matching `Set-LapsADPasswordExpirationTime` without `-WhenEffective`.
- The configuration file is secret-free and written atomically; connection
  settings from 1.x must be entered again.
- The audit journal is written by Rust commands rather than the UI.

### Fixed

- Encrypted LAPS no longer fails on a size field that includes the 16-byte
  header, a big-endian size, a zero timestamp or a headerless DPAPI-NG block.
- The session, the password card and the clipboard are cleared on sign-out and
  on session loss; the clipboard wipe reports failures instead of failing
  silently.
- A late search/rotation response can no longer restore a card the operator
  already cleared.
- The saved interface language is applied on start-up.
- Rapid settings edits no longer overwrite each other; the connection test
  saves the draft before testing.
- Audit pagination de-duplicates boundary rows and ignores stale responses.

### Removed

- `src-tauri/scripts/*.ps1`, generated temporary scripts, `-EncodedCommand`,
  `powershell.exe` execution and `tauri-plugin-shell`.
- The PowerShell decryption fallback (`decrypt_module.rs`).
- Persisting credentials and the DPAPI-encrypted 1.x configuration format.

### Security

- LDAPS or StartTLS is mandatory; plain LDAP is rejected before credentials
  are sent. Certificate verification is on by default.
- The decrypted API buffer is zeroized before it is freed; the sign-in password
  is held in `Zeroizing<String>`.
- LDAP filter values are escaped per RFC 4515 and validated against a character
  set; the search is restricted to computer objects.
- External links use an allow-list and the OS handler, without a shell.
- WebView2 autofill, password save, DevTools (release), context menus, zoom and
  browser accelerators are disabled; the CSP allows only local content.

## [2.0.0] - 2026-10-05

### Added

- Initial Tauri 2 + React implementation of the internal LAPS reader for the
  KMAruda support team: sign-in, search, password display, expiration reset,
  local audit and a Russian/English interface. The AD layer used PowerShell
  scripts and the system LAPS module.

[2.6.6]: https://github.com/KirillGrachev/LAPS/compare/v2.6.5...v2.6.6
[2.6.5]: https://github.com/KirillGrachev/LAPS/compare/v2.6.4...v2.6.5
[2.6.4]: https://github.com/KirillGrachev/LAPS/compare/v2.6.3...v2.6.4
[2.6.3]: https://github.com/KirillGrachev/LAPS/compare/v2.6.2...v2.6.3
[2.6.2]: https://github.com/KirillGrachev/LAPS/compare/v2.6.1...v2.6.2
[2.4.0]: https://github.com/KirillGrachev/LAPS/compare/v2.3.1...v2.4.0
[2.3.1]: https://github.com/KirillGrachev/LAPS/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/KirillGrachev/LAPS/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/KirillGrachev/LAPS/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/KirillGrachev/LAPS/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/KirillGrachev/LAPS/releases/tag/v2.0.0

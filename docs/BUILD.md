# Build and packaging

## Prerequisites

| Tool                      | Version                              | Notes                                                                 |
| ------------------------- | ------------------------------------ | --------------------------------------------------------------------- |
| Windows                   | 10/11 or Server 2019+                | The app targets WebView2; packaging is Windows-only                   |
| Node.js                   | 22 or newer (22 in CI)               | npm ships with it                                                     |
| Rust                      | 1.92 or newer, MSVC toolchain        | `rustup default stable-x86_64-pc-windows-msvc`                        |
| Visual Studio Build Tools | 2022, "Desktop development with C++" | Includes the Windows 10/11 SDK and MSVC v143                          |
| WebView2 Runtime          | Evergreen                            | Present on current Windows; the installer also bundles a bootstrapper |
| NSIS                      | fetched by Tauri                     | No manual install; Tauri downloads the tooling on the first bundle    |
| Microsoft Edge            | preinstalled                         | `npm run e2e` uses the Edge channel; no Playwright browser download   |

The Rust toolchain needs `rustfmt` and `clippy` for the checks:

```powershell
rustup component add rustfmt clippy
```

## Development

```powershell
npm ci
npm run tauri dev
```

`npm run tauri dev` starts Vite on port 1420 and the Tauri shell. The browser
preview (`npm run dev`) uses the mock IPC layer and needs no domain, no LDAP and
no WebView2 host — useful for UI work.

## Checks

```powershell
npm run format:check
npm run lint
npm run typecheck
npm test
npm run e2e
npm run build

cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --locked
```

The same commands run in CI on Linux and Windows. The Linux job installs
`libwebkit2gtk-4.1-dev`, GTK 3, appindicator, librsvg, OpenSSL and keyutils
headers; Tauri's `generate_context!` embeds `dist`, so the frontend is built
before Cargo runs.

## Release installer

```powershell
npm run tauri build
```

Output:

```
src-tauri/target/release/bundle/nsis/KMAruda.LAPS_X.Y.Z_x64-setup.exe
src-tauri/target/release/bundle/msi/KMAruda.LAPS_X.Y.Z_x64_ru-RU.msi
```

Tauri produces 24 MSI locales and a 29-language NSIS setup. The complete
release adds the remaining installers:

```powershell
pwsh -NoProfile -File scripts/build-custom-msis.ps1
pwsh -NoProfile -File scripts/build-custom-nsis.ps1
```

`build-custom-msis.ps1` builds az-AZ, be-BY, ga-IE, hy-AM, ka-GE, kk-KZ, ky-KG,
mt-MT, tg-TJ, tk-TM and uz-UZ from the committed WXL files, then copies the
English MSI to `KMAruda.LAPS_X.Y.Z_x64_unified.msi`. The unified MSI contains
all 35 application languages with an English installer UI.
`build-custom-nsis.ps1` adds the six custom languages (Azerbaijani, Kazakh,
Kyrgyz, Maltese, Tajik and Turkmen) to the generated 29-language NSIS setup. It
installs the 17 additional standard Tauri message sets and the 6 custom ones
(23 committed message files in total), the 12 MUI overrides that provide the
missing `MULTIUSER` strings, and the Polish override that adds the missing
`noPermissionToCloseApp` string and the current WebView2 exit-code variable,
then patches the generated `installer.nsi` and recompiles the setup executable
under the same versioned file name. The resulting installer resolves every
string for all 35 languages, with no missing lang-string fallback.

The MSI is built by WiX 3.14. On a workstation whose `%TEMP%` contains
non-ASCII characters, `light.exe` can fail with `LGHT0001` /
`0x8007007B` while creating the cabinet. The custom MSI script sets `TEMP` and
`TMP` to an ASCII target directory; keep `C:\Temp` available for manual runs.
GitHub runners use ASCII paths, so CI is not affected.

The NSIS package uses the branded header/sidebar images from
`src-tauri/installer/`, offers per-user and per-machine installs, includes the
WebView2 bootstrapper and runs `installer/hooks.nsh` to close a running instance
before an upgrade. The NSIS uninstaller uses `installer/uninstaller.ico` and the
same header; shortcuts get the application icon. There is no PowerShell in the
payload.

The MSI wizard uses `installer/wix-banner.bmp` and `installer/wix-dialog.bmp`;
the product icon comes from `icons/icon.ico`.

![Installer header](installer-header.png)
![Installer sidebar](installer-sidebar.png)

## Code signing

Unsigned builds trigger SmartScreen. Windows signing (Authenticode) uses a
certificate from the Windows certificate store. The bundled
`scripts/sign-windows.ps1` signs the latest NSIS installer with `signtool`:

```powershell
$env:CODE_SIGN_CERT_SHA1 = "<certificate thumbprint>"
npm run sign:windows
```

The thumbprint must be a 40-hex SHA-1 value of the certificate.
Alternatively configure `bundle.windows.certificateThumbprint` and
`bundle.windows.digestAlgorithm` in `src-tauri/tauri.conf.json` for the same
certificate. Keep signing secrets out of the repository and CI logs.

`TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` are not
Windows signing keys: they only sign the Tauri updater artifacts. Setting them
does not sign the installer and does not silence SmartScreen.

The release workflow currently publishes the unsigned installer and its
SHA-256; add the signing step there once a certificate is available.

## CI artifacts

The `Rust backend (Windows)` job builds the NSIS installer on every push and
pull request and uploads it as the `kmaruda-laps-nsis` artifact. The tag-driven
`Release` workflow builds the custom installer languages, attaches all 35
per-language MSIs, the unified MSI, the NSIS setup and
`SHA256SUMS-windows-x64.txt` to the GitHub release.

## Repository hygiene

`dist/`, `node_modules/`, `src-tauri/target/` and `src-tauri/gen/` are ignored.
`.gitattributes` normalizes text to LF and marks binary assets; `.editorconfig`
and Prettier define four-space, 120-column formatting for the frontend.

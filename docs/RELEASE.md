# Release process

## Version

One version for the whole product, in three places:

| File | Field |
| --- | --- |
| `package.json` | `version` |
| `src-tauri/Cargo.toml` | `[package] version` |
| `src-tauri/tauri.conf.json` | `version` |

`npm run check:version` (and the Vitest suite) fails when they diverge. Update
`CHANGELOG.md` in the same commit.

The Cargo lockfile records the crate version too; run
`cargo check --manifest-path src-tauri/Cargo.toml` after the bump so
`Cargo.lock` is refreshed.

## Checklist

1. Land all changes on `main` with green CI.
2. Bump the version in the three files and update `CHANGELOG.md`.
3. Write `docs/release-notes/vX.Y.Z.md` from
   [RELEASE_NOTES_TEMPLATE.md](RELEASE_NOTES_TEMPLATE.md). Every bullet ends
   with the commit link(s) that produced it; the commit body itself contains
   only the description, without nested commit titles.
4. Run the manual domain checklist in [TESTING.md](TESTING.md).
5. Tag and push:

   ```powershell
   git tag v2.3.1
   git push origin v2.3.1
   ```

6. The `Release` workflow verifies the tag against the version, generates the
   CycloneDX SBOM, builds the per-language MSI installers, the unified MSI and
   the 35-language NSIS installer, packages the portable build and the PDB
   symbols, writes `SHA256SUMS-windows-x64.txt` (one line per artifact,
   including every MSI) and publishes the notes from
   `docs/release-notes/vX.Y.Z.md`.
7. Verify the release assets, the checksum and the release notes.

## Release assets

Release and dry-run packaging require the exact 41-file set below, including
the non-empty PDB symbols archive; missing artifacts fail verification.

| Asset | Contents |
| --- | --- |
| `KMAruda.LAPS_X.Y.Z_x64-setup.exe` | NSIS installer, 35 installer languages, per-user or per-machine, WebView2 bootstrapper |
| `KMAruda.LAPS_X.Y.Z_x64_<language>.msi` | MSI payload for enterprise deployment, one file per app language (35 total) |
| `KMAruda.LAPS_X.Y.Z_x64_unified.msi` | One MSI with all 35 app languages; installer UI is English |
| `KMAruda.LAPS_X.Y.Z_windows-x64_portable.zip` | The executable without an installer |
| `KMAruda.LAPS_X.Y.Z_windows-x64_symbols.zip` | PDB symbols for crash analysis |
| `npm.cdx.json` | CycloneDX SBOM of the npm dependencies |
| `SHA256SUMS-windows-x64.txt` | SHA-256 of every Windows artifact above |

The portable build still needs the WebView2 Runtime, which current Windows
provides; it does not carry the bootstrapper.

The 35 per-language MSIs use the same 35 language codes as the application.
Tauri/WiX produces 24 of them directly: bg-BG, cs-CZ, da-DK, de-DE, el-GR,
en-US, es-ES, et-EE, fi-FI, fr-FR, hr-HR, hu-HU, it-IT, lt-LT, lv-LV, nl-NL,
pl-PL, pt-PT, ro-RO, ru-RU, sk-SK, sl-SI, sv-SE and uk-UA. The remaining 11
(az-AZ, be-BY, ga-IE, hy-AM, ka-GE, kk-KZ, ky-KG, mt-MT, tg-TJ, tk-TM and
uz-UZ) are built by `scripts/build-custom-msis.ps1` from the Tauri-generated
WiX object and the committed full WXL sources in
`src-tauri/installer/wixui/`. `ky-KG`, `tk-TM` and `uz-UZ` suppress WiX ICE24
because their valid LCIDs are rejected by that validation rule.

The unified MSI is the Tauri `en-US` MSI copied to the `_unified` name. Its
application payload contains all 35 application languages; only the installer
UI itself is English. Because it is a byte-for-byte copy of the `en-US` MSI,
both files intentionally share the same SHA-256 hash in the checksum file.

The NSIS installer is fully localized for all 35 languages: the 29 standard
Tauri languages plus the six committed custom languages (Azerbaijani, Kazakh,
Kyrgyz, Maltese, Tajik and Turkmen). Because Tauri only bundles the 29 standard
languages, the repository commits 23 Tauri message files for the languages it
does not bundle — 17 additional standard languages and the 6 custom ones —
along with 12 MUI overrides that supply the missing `MULTIUSER` strings and a
Polish override that adds the missing `noPermissionToCloseApp` string and the
current WebView2 exit-code variable. `scripts/build-custom-nsis.ps1` installs
the custom MUI and language files, patches the Tauri-generated `installer.nsi`
to register the six additional languages, and recompiles the setup executable
under the same versioned file name, so the final setup resolves every string
for all 35 languages with no missing lang-string fallback.

## Signing

The workflow publishes an unsigned installer by default. To sign, add the
certificate to the runner (for example with Azure Trusted Signing or a PFX in
secrets) and configure `bundle.windows.certificateThumbprint` or the
`TAURI_SIGNING_PRIVATE_KEY` variables. Never commit a certificate or a private
key, and never echo secrets in workflow logs. Record the signature status in the
release notes until signing is enabled.

## Release notes

Start from [RELEASE_NOTES_TEMPLATE.md](RELEASE_NOTES_TEMPLATE.md). Group changes
by Features, Fixes and Internal, link every bullet to its commit, end with the
`Full Changelog` compare link and the SmartScreen note. Do not include internal
host names, domain names or account names.

## Rollback

Keep the previous installer and its SHA-256. The application stores no secrets,
so a downgrade only requires reinstalling the older build; the configuration
format is additive within 2.x. If a release is broken, mark it as such on
GitHub and publish a fixed patch version rather than moving the tag.

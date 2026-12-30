# Embedded Configuration

## Overview

Managed builds of KMAruda LAPS embed an organization-wide configuration profile at compile time. The profile is supplied via a JSON file and baked into the binary using the `embedded-config` feature flag. At runtime, managed fields are enforced in Rust and cannot be altered by end users.

## Build Instructions

From the repository root, save the fictional example below as `profiles/demo.json` and resolve its absolute path before building. Cargo runs the build script from the crate directory (`src-tauri`), not necessarily the directory where you started the command.

```powershell
$env:LAPS_EMBED_CONFIG = (Resolve-Path -LiteralPath '.\profiles\demo.json' -ErrorAction Stop).Path
npm ci
npm run tauri build -- --features embedded-config
```

This command builds the frontend, the managed release executable and the configured Windows installer bundles. The public release workflow builds the regular (non-managed) application; it does not supply an organization profile or enable the embedded-config feature. For local managed packaging prerequisites and output paths, see [Build and packaging](BUILD.md). Keep profiles out of version control; never put credentials in them. The demo profile is for testing only, not for deployment.

## Profile Envelope

The JSON file must conform to this envelope:

```json
{
  "format": "kmaruda-laps/config",
  "profile": "Demo",
  "revision": 1,
  "config": {
    "schemaVersion": 1,
    "ldapUrl": "ldaps://dc.demo.test",
    "baseDn": "OU=Workstations,DC=demo,DC=test",
    "useStartTls": false,
    "allowInvalidTls": false,
    "auditEnabled": true,
    "clipboardClearSeconds": 30,
    "testMode": false
  }
}
```

### Managed Fields (Organization)

| Field | Type | Description |
|-------|------|-------------|
| `schemaVersion` | integer | Config schema version |
| `ldapUrl` | string | LDAP/LDAPS server URL |
| `baseDn` | string | Base distinguished name for searches |
| `useStartTls` | boolean | Use StartTLS on ldap:// connections |
| `allowInvalidTls` | boolean | Allow invalid/self-signed certificates |
| `auditEnabled` | boolean | Enable audit logging |
| `clipboardClearSeconds` | integer | Seconds before clipboard is cleared |
| `testMode` | boolean | Enable test mode (non-production) |

### Local User Preferences

The following fields remain user-configurable and are not managed:

- `theme` — UI theme preference
- `language` — UI language preference

## Security Constraints

**No credentials in the profile.** Before embedding, the build validates the envelope and known fields, rejects unknown or duplicate keys and credential-bearing LDAP URLs, and serializes only approved non-secret settings. An invalid profile stops the build. Enter bind passwords at login; never put credentials in any profile field.

**Enforcement.** Organization values are enforced in Rust on both load and save operations. They cannot be overridden by `config.json` or the settings UI. In a managed build, the UI hides AD and Security settings sections; only theme and language remain available to the user.

## Encryption at Rest

- `config.json` and `window.json` are encrypted using **KMLAPS1** format: AES-256-GCM with a DPAPI-wrapped master key.
- Audit logs and application logs are DPAPI-sealed per line.
- Legacy plaintext config/window formats are automatically migrated to the encrypted format on first launch.

## Testing

From the repository root, use only a fictional fixture for the local tests. Resolve its path before invoking Cargo, and build the frontend before compiling the Rust crate:

```powershell
$env:LAPS_EMBED_CONFIG = (Resolve-Path -LiteralPath '.\profiles\demo.json' -ErrorAction Stop).Path
npm ci
npm run build
cargo test --manifest-path src-tauri/Cargo.toml --locked --features embedded-config
npm test
npm run e2e
npm run lint
npm run typecheck
```

These checks do not produce or validate installer bundles. To verify packaging, run the separate release build above. The browser test suite uses mock IPC; no real directory service or credentials are required.

# Embedded Configuration

## Overview

Managed builds of KMAruda LAPS embed an organization-wide configuration profile at compile time. The profile is supplied via a JSON file and baked into the binary using the `embedded-config` feature flag. At runtime, managed fields are enforced in Rust and cannot be altered by end users.

## Build Instructions

Set the environment variable to point at your profile JSON, then build with the embedded-config feature:

```powershell
$env:LAPS_EMBED_CONFIG = "profiles/organization.json"
npm run tauri build -- --features embedded-config
```

The resulting portable ZIP (`KMAruda.LAPS_<version>_windows-x64_portable.zip`) and `SHA256SUMS` are published by the release workflow alongside installers. The portable ZIP requires no installer.

## Profile Envelope

The JSON file must conform to this envelope:

```json
{
  "format": "kmaruda-laps/config",
  "profile": "Organization",
  "revision": 1,
  "config": {
    "schemaVersion": 1,
    "ldapUrl": "ldaps://dc.example.com",
    "baseDn": "OU=Workstations,DC=example,DC=com",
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

**No credentials in the profile.** The build fails if any credential-like keys (passwords, secrets, bind credentials) are present in the JSON. LAPS bind passwords are entered at login time and are never persisted to disk or embedded in the binary.

**Enforcement.** Organization values are enforced in Rust on both load and save operations. They cannot be overridden by `config.json` or the settings UI. In a managed build, the UI hides AD and Security settings sections; only theme and language remain available to the user.

## Encryption at Rest

- `config.json` and `window.json` are encrypted using **KMLAPS1** format: AES-256-GCM with a DPAPI-wrapped master key.
- Audit logs and application logs are DPAPI-sealed per line.
- Legacy plaintext config/window formats are automatically migrated to the encrypted format on first launch.

## Testing

Run the following commands to validate an embedded-config build:

```bash
cargo test --features embedded-config
npm test
npm run e2e
npm run lint
npm run typecheck
```

Use a temporary profile file under `profiles/` for local testing. Ensure the profile passes validation before building.

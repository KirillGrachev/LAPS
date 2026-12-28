# Organization profiles

This folder is for local, organization-specific embedded configuration profiles.
Profiles must not be committed to Git: they may contain internal LDAP/domain
names and other non-public deployment details.

Use one JSON file per organization, for example `profiles/organization.json`, then:

```powershell
$env:LAPS_EMBED_CONFIG = "profiles/organization.json"
npm run tauri build -- --features embedded-config
```

See `docs/EMBEDDED-CONFIG.md` for the envelope format, managed fields and
security rules. Never put a password, bind credential or other secret in a
profile; the build rejects credential-like keys.
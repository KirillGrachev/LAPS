/**
 * IPC contracts between the frontend and the Rust backend.
 *
 * Field names are camelCase (Rust structs serialize with
 * `#[serde(rename_all = "camelCase")]`). Keep in sync with
 * `src-tauri/src/services/**` - any contract change on the backend
 * must be reflected here.
 */

import type { Language } from './i18n/languages';

export type Theme = 'light' | 'dark' | 'system';

export type { Language };

/** App configuration (response of `load_config` / `save_config`). */
export interface AppConfig {
    /** config.json schema version. */
    schemaVersion: number;
    theme: Theme;
    language: Language;
    /** Domain controller address: `ldap://dc1.company.ru` / `ldaps://...`. */
    ldapUrl: string;
    /** Search root; empty means `defaultNamingContext` from rootDSE is used. */
    baseDn: string;
    useStartTls: boolean;
    /** Skip TLS certificate validation (internal CAs). */
    allowInvalidTls: boolean;
    auditEnabled: boolean;
    /** Clipboard auto-clear after password copy, in seconds (0 - disabled). */
    clipboardClearSeconds: number;
    /** Test mode: demo data instead of Active Directory queries. */
    testMode: boolean;
}

/** Payload for `save_config`: same config without server-computed fields. */
export type SaveConfigRequest = Omit<AppConfig, 'schemaVersion'>;

/** LAPS password storage flavor (serializes `LapsFlavor`). */
export type LapsFlavor = 'legacy' | 'windowsPlain' | 'windowsEncrypted' | 'none';

/** LAPS computer record (response of `search_computer` / `rotate_password`). */
export interface LapsInfo {
    dn: string;
    computerName: string;
    dnsHostName: string | null;
    operatingSystem: string | null;
    flavor: LapsFlavor;
    /** Managed local account name (from the Windows LAPS JSON). */
    accountName: string | null;
    /** Password; `null` for encrypted storage (`windowsEncrypted`). */
    password: string | null;
    /** Last password update time, RFC 3339 (local time). */
    updatedAt: string | null;
    /** Password expiration time, RFC 3339 (local time); `null` means reset/not set. */
    expiresAt: string | null;
    /** Password obtained by decrypting msLAPS-EncryptedPassword (KDS/DPAPI-NG). */
    decrypted: boolean;
    /** Decryption method: `dpapi-ng` (native Windows LAPS / DPAPI-NG). */
    decryptMethod?: string | null;
    /** Technical reason why the encrypted password could not be decrypted. */
    decryptError?: string | null;
    legacyPresent: boolean;
    windowsPlainPresent: boolean;
    encryptedPresent: boolean;
    /** Whether password reset/expiration extension is available. */
    rotationPossible: boolean;
}

/** Result of `test_ldap_connection`. */
export interface ConnectionTest {
    bindMs: number;
    serverDnsName: string | null;
    defaultNamingContext: string | null;
    /** Test mode: `integrated` | `account` | `anonymous`. */
    authMode: 'integrated' | 'account' | 'anonymous';
}

/** Login session (response of `session_status` / `login`). Contains no secrets. */
export interface SessionInfo {
    /** `DOMAIN\user@MACHINE` (SSO) or the explicit login account. */
    actor: string;
    integrated: boolean;
}

export type AuditAction =
    | 'search'
    | 'search_failed'
    | 'rotate'
    | 'rotate_failed'
    | 'copy'
    | 'config_saved'
    | 'login'
    | 'logout'
    | 'connection_test';

export interface AuditEvent {
    /** RFC 3339 with local offset. */
    ts: string;
    /** Subject: `DOMAIN\user@MACHINE` or the service account DN. */
    actor: string;
    action: AuditAction;
    target: string;
    flavor?: string;
    /** `OK` or a stable error code. */
    code: string;
    details?: string;
}

/** Audit log page (response of `list_audit`). */
export interface AuditPage {
    entries: AuditEvent[];
    total: number;
    /** Some media/rows were unreadable; total counts readable entries only. */
    incomplete?: boolean;
}

/** Environment info (response of `app_environment`). */
export interface AppEnvironment {
    version: string;
    os: string;
    arch: string;
    /** Integrated authentication available (Windows builds). */
    integratedAuthAvailable: boolean;
    /** Current Windows session: `DOMAIN\user@MACHINE`. */
    windowsIdentity: string;
}

/** Unified backend error format (`AppError` → JSON). */
export interface IpcError {
    code: string;
    message: string;
    details?: string;
}

/**
 * Mock IPC implementation for developing the UI in the browser (`npm run dev`
 * outside Tauri). It mirrors the Rust command contracts and keeps state in
 * localStorage so settings and the audit log survive page reloads.
 *
 * Demo computers cover all domain logic scenarios:
 * * `WS01`      - Windows LAPS, plain-text storage (main scenario);
 * * `SRV-LEG01` - legacy LAPS (ms-Mcs-AdmPwd);
 * * `WS03`      - Windows LAPS, encrypted password only (diagnostics);
 * * `WS04`      - Windows LAPS, decrypted via DPAPI-NG (decrypted: true);
 * * `WS-NOLAPS` - computer without LAPS data (NO_LAPS_DATA error);
 * * anything else - COMPUTER_NOT_FOUND.
 */
import type { AppConfig, AuditEvent, AuditPage, AppEnvironment, ConnectionTest, LapsInfo, IpcError } from '../types';

const LS_CONFIG = 'kmaruda-laps-mock-config';
const LS_AUDIT = 'kmaruda-laps-mock-audit';
const LS_EMBEDDED_PROFILE = 'kmaruda-laps-mock-embedded-profile';

interface EmbeddedProfileMeta {
    profile: string | null;
    revision: number | null;
}

function loadEmbeddedProfileMeta(): EmbeddedProfileMeta | null {
    try {
        const raw = localStorage.getItem(LS_EMBEDDED_PROFILE);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && 'profile' in parsed && 'revision' in parsed) {
            return {
                profile: typeof parsed.profile === 'string' ? parsed.profile : null,
                revision: typeof parsed.revision === 'number' ? parsed.revision : null,
            };
        }
        return null;
    } catch {
        return null;
    }
}

export function setMockEmbeddedProfile(value: EmbeddedProfileMeta | null): void {
    if (typeof localStorage === 'undefined') return;
    if (value === null) {
        localStorage.removeItem(LS_EMBEDDED_PROFILE);
    } else {
        localStorage.setItem(LS_EMBEDDED_PROFILE, JSON.stringify(value));
    }
}

/** Login session lives only in tab memory (as on the backend). */
let mockSession: { actor: string; integrated: boolean } | null = null;

/** In-memory clipboard replacement: the web version never touches the system clipboard. */
let mockClipboardTicket: string | null = null;
let mockClipboardCounter = 0n;
let mockClipboardTimer: ReturnType<typeof setTimeout> | null = null;

function clearMockClipboard() {
    if (mockClipboardTimer !== null) clearTimeout(mockClipboardTimer);
    mockClipboardTimer = null;
    mockClipboardTicket = null;
}

/** Test mode comes from the real config (in desktop it is not stored in localStorage). */
let mockTestMode = false;

export function setMockTestMode(value: boolean): void {
    mockTestMode = value;
}

const DEFAULT_CONFIG: AppConfig = {
    schemaVersion: 1,
    theme: 'system',
    language: 'ru',
    ldapUrl: 'ldap://dc1.company.ru',
    baseDn: 'DC=company,DC=ru',
    useStartTls: false,
    allowInvalidTls: false,
    auditEnabled: true,
    clipboardClearSeconds: 30,
    testMode: false,
};

/** Reset demo session (test mode switch, logout). */
export function mockResetSession(): void {
    mockSession = null;
    clearMockClipboard();
}

function loadConfig(): AppConfig {
    try {
        const raw = localStorage.getItem(LS_CONFIG);
        if (!raw) return { ...DEFAULT_CONFIG };
        return { ...DEFAULT_CONFIG, ...JSON.parse(raw) };
    } catch {
        return { ...DEFAULT_CONFIG };
    }
}

function saveConfig(config: AppConfig) {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(LS_CONFIG, JSON.stringify(config));
}

function loadAudit(): AuditEvent[] {
    try {
        const raw = localStorage.getItem(LS_AUDIT);
        return raw ? (JSON.parse(raw) as AuditEvent[]) : [];
    } catch {
        return [];
    }
}

function pushAudit(event: Omit<AuditEvent, 'ts' | 'actor'>) {
    const config = loadConfig();
    if (!config.auditEnabled) return;
    const entry: AuditEvent = {
        ts: new Date().toISOString(),
        actor: mockSession?.actor ?? 'MOCK\\engineer@DEV-PC',
        ...event,
    };
    if (typeof localStorage === 'undefined') return;
    const events = loadAudit();
    events.unshift(entry);
    localStorage.setItem(LS_AUDIT, JSON.stringify(events.slice(0, 500)));
}

function fail(code: string, message: string): never {
    const error: IpcError = { code, message };
    throw error;
}

function futureDate(days: number): string {
    const d = new Date();
    d.setDate(d.getDate() + days);
    return d.toISOString();
}

function demoComputer(query: string): LapsInfo {
    const name = query.trim().toUpperCase();
    if (name === 'WS01' || name === 'WS01.COMPANY.RU') {
        return {
            dn: 'CN=WS01,OU=Workstations,DC=company,DC=ru',
            computerName: 'WS01',
            dnsHostName: 'ws01.company.ru',
            operatingSystem: 'Windows 11 Pro',
            flavor: 'windowsPlain',
            accountName: 'Administrator',
            password: 'A6a3#7%eb!57be4a4B',
            updatedAt: new Date(Date.now() - 86400000 * 12).toISOString(),
            expiresAt: futureDate(18),
            decrypted: false,
            legacyPresent: false,
            windowsPlainPresent: true,
            encryptedPresent: false,
            rotationPossible: true,
            decryptMethod: null,
            decryptError: null,
        };
    }
    if (name === 'SRV-LEG01') {
        return {
            dn: 'CN=SRV-LEG01,OU=Servers,DC=company,DC=ru',
            computerName: 'SRV-LEG01',
            dnsHostName: 'srv-leg01.company.ru',
            operatingSystem: 'Windows Server 2016 Standard',
            flavor: 'legacy',
            accountName: null,
            password: 'lVP;H3{.l99x0+',
            updatedAt: null,
            expiresAt: futureDate(3),
            decrypted: false,
            legacyPresent: true,
            windowsPlainPresent: false,
            encryptedPresent: false,
            rotationPossible: true,
            decryptMethod: null,
            decryptError: null,
        };
    }
    if (name === 'WS03') {
        return {
            dn: 'CN=WS03,OU=Workstations,DC=company,DC=ru',
            computerName: 'WS03',
            dnsHostName: 'ws03.company.ru',
            operatingSystem: 'Windows 11 Enterprise',
            flavor: 'windowsEncrypted',
            accountName: null,
            password: null,
            updatedAt: null,
            expiresAt: futureDate(9),
            decrypted: false,
            legacyPresent: false,
            windowsPlainPresent: false,
            encryptedPresent: true,
            rotationPossible: true,
            decryptMethod: null,
            decryptError: 'NCryptUnprotectSecret: HRESULT 0x80090016',
        };
    }
    if (name === 'WS04') {
        return {
            dn: 'CN=WS04,OU=Workstations,DC=company,DC=ru',
            computerName: 'WS04',
            dnsHostName: 'ws04.company.ru',
            operatingSystem: 'Windows 11 Pro',
            flavor: 'windowsEncrypted',
            accountName: 'Administrator',
            password: 'D3crypt3d!ViaDpapiNg',
            updatedAt: new Date(Date.now() - 86400000 * 5).toISOString(),
            expiresAt: futureDate(25),
            legacyPresent: false,
            windowsPlainPresent: false,
            encryptedPresent: true,
            rotationPossible: true,
            decrypted: true,
            decryptMethod: 'dpapi-ng',
            decryptError: null,
        };
    }
    if (name === 'WS-NOLAPS') {
        fail(
            'NO_LAPS_DATA',
            'Компьютер WS-NOLAPS найден, но пароля LAPS не видно: машина не управляется LAPS, пароль ещё не сгенерирован, либо вашей учётной записи не делегировано право чтения атрибутов LAPS.',
        );
    }
    fail('COMPUTER_NOT_FOUND', `Компьютер не найден в Active Directory: «${query}» не найден в DC=company,DC=ru.`);
}

/** Mock backend IPC for test mode, including network delay. */
export async function mockInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    await new Promise((resolve) => setTimeout(resolve, 350));

    switch (cmd) {
        case 'load_config': {
            return loadConfig() as T;
        }
        case 'session_status':
            return mockSession as T;
        case 'login': {
            clearMockClipboard();
            const config = loadConfig();
            if (!config.ldapUrl && !config.testMode && !mockTestMode) {
                fail('CONFIG_ERROR', 'Не указан адрес контроллера домена.');
            }
            if (args?.sso) {
                mockSession = { actor: 'MOCK\\engineer@DEV-PC', integrated: true };
            } else {
                const account = String(args?.account ?? '').trim();
                const password = String(args?.password ?? '');
                if (!config.testMode && !mockTestMode) {
                    if (!account) fail('VALIDATION', 'Укажите учётную запись');
                    if (!password) fail('VALIDATION', 'Укажите пароль');
                    if (password === 'bad') fail('LDAP_AUTH', 'неверный логин или пароль');
                }
                mockSession = {
                    actor: account ? `${account.toUpperCase()}@DEV-PC` : 'MOCK\\demo@DEV-PC',
                    integrated: false,
                };
            }
            pushAudit({ action: 'login', target: mockSession?.actor ?? '-', code: 'OK' });
            return mockSession as T;
        }
        case 'logout': {
            if (mockSession) {
                pushAudit({ action: 'logout', target: mockSession.actor, code: 'OK' });
            }
            mockResetSession();
            return undefined as T;
        }
        case 'save_config': {
            const request = (args?.config ?? {}) as Partial<AppConfig>;
            const previous = loadConfig();
            const config: AppConfig = { ...previous, ...request };
            if (
                previous.ldapUrl !== config.ldapUrl ||
                previous.baseDn !== config.baseDn ||
                previous.useStartTls !== config.useStartTls ||
                previous.allowInvalidTls !== config.allowInvalidTls ||
                previous.testMode !== config.testMode
            ) {
                clearMockClipboard();
            }
            saveConfig(config);
            pushAudit({ action: 'config_saved', target: config.ldapUrl || '-', code: 'OK' });
            return config as T;
        }
        case 'test_ldap_connection': {
            const config = loadConfig();
            if (!config.ldapUrl && !config.testMode && !mockTestMode) {
                fail('CONFIG_ERROR', 'Не указан адрес контроллера домена.');
            }
            const result: ConnectionTest = {
                bindMs: 42,
                serverDnsName: 'dc1.company.ru',
                defaultNamingContext: 'DC=company,DC=ru',
                authMode: mockSession ? (mockSession.integrated ? 'integrated' : 'account') : 'anonymous',
            };
            pushAudit({
                action: 'connection_test',
                target: config.ldapUrl || 'test-mode',
                code: 'OK',
                details: 'bind 42 мс',
            });
            return result as T;
        }
        case 'search_computer': {
            if (!mockSession) fail('NOT_AUTHENTICATED', 'Требуется вход: выполните аутентификацию, чтобы продолжить');
            const query = String(args?.query ?? '');
            if (!query.trim()) fail('VALIDATION', 'Введите имя компьютера, FQDN или IP-адрес');
            try {
                const info = demoComputer(query);
                pushAudit({ action: 'search', target: info.computerName, flavor: info.flavor, code: 'OK' });
                return info as T;
            } catch (err) {
                const ipc = err as IpcError;
                // Test-mode log mirrors the backend: failed searches also write
                // a search_failed entry with the error code.
                pushAudit({
                    action: 'search_failed',
                    target: query.trim(),
                    code: ipc.code ?? 'UNKNOWN',
                    details: ipc.message,
                });
                throw err;
            }
        }
        case 'rotate_password': {
            if (!mockSession) fail('NOT_AUTHENTICATED', 'Требуется вход: выполните аутентификацию, чтобы продолжить');
            const dn = String(args?.dn ?? '');
            const mode = String(args?.mode ?? '');
            try {
                const name = dn.replace(/^CN=/i, '').split(',')[0];
                const info = demoComputer(name);
                if (!info.rotationPossible) {
                    fail('NO_LAPS_DATA', 'На объекте компьютера нет атрибута срока истечения LAPS');
                }
                let expiresAt: string;
                if (mode === 'now') {
                    expiresAt = new Date().toISOString();
                } else {
                    const parsed = new Date(String(args?.localDateTime ?? ''));
                    if (Number.isNaN(parsed.getTime())) {
                        fail('VALIDATION', 'Некорректная дата/время: ожидается формат ГГГГ-ММ-ДДTЧЧ:ММ');
                    }
                    expiresAt = parsed.toISOString();
                }
                const rotated: LapsInfo = { ...info, expiresAt };
                pushAudit({
                    action: 'rotate',
                    target: info.computerName,
                    flavor: info.flavor,
                    code: 'OK',
                    details: mode === 'now' ? 'reset-now' : `set:${args?.localDateTime ?? ''}`,
                });
                return rotated as T;
            } catch (err) {
                const ipc = err as IpcError;
                pushAudit({
                    action: 'rotate_failed',
                    target: dn || '-',
                    code: ipc.code ?? 'UNKNOWN',
                    details: ipc.message,
                });
                throw err;
            }
        }
        case 'write_clipboard_text': {
            const text = String(args?.text ?? '');
            if (!text || new TextEncoder().encode(text).length > 64 * 1024 || text.includes('\x00'))
                fail('VALIDATION', 'Invalid clipboard value');
            clearMockClipboard();
            const ticket = (++mockClipboardCounter).toString();
            mockClipboardTicket = ticket;
            const clearSeconds = loadConfig().clipboardClearSeconds;
            if (clearSeconds > 0) {
                mockClipboardTimer = setTimeout(() => {
                    if (mockClipboardTicket === ticket) clearMockClipboard();
                }, clearSeconds * 1000);
            }
            return { ticket, clearSeconds } as T;
        }
        case 'clear_clipboard_if_current': {
            if (mockClipboardTicket !== String(args?.ticket ?? '')) return false as T;
            clearMockClipboard();
            return true as T;
        }
        case 'note_password_copied': {
            if (!mockSession) fail('NOT_AUTHENTICATED', 'Требуется вход');
            pushAudit({ action: 'copy', target: String(args?.computerName ?? '-'), code: 'OK' });
            return undefined as T;
        }
        case 'list_audit': {
            const limit = Number(args?.limit ?? 50);
            const offset = Number(args?.offset ?? 0);
            const events = loadAudit();
            const page: AuditPage = {
                entries: events.slice(offset, offset + limit),
                total: events.length,
            };
            return page as T;
        }
        case 'embedded_profile_meta': {
            return loadEmbeddedProfileMeta() as T;
        }
        case 'open_audit_folder':
        case 'open_external':
        case 'set_clipboard_guard':
        case 'clear_clipboard_guard':
            return undefined as T;
        case 'app_environment': {
            const env: AppEnvironment = {
                version: typeof __APP_VERSION__ !== 'undefined' ? __APP_VERSION__ : '2.0.0-mock',
                os: 'browser-mock',
                arch: 'web',
                integratedAuthAvailable: false,
                windowsIdentity: 'MOCK\\engineer@DEV-PC',
            };
            return env as T;
        }
        default:
            throw new Error(`mockInvoke: неизвестная команда ${cmd}`);
    }
}

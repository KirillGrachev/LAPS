/// <reference types="vite/client" />
import type { IpcError } from '../types';
import { system } from './system';
import { mockInvoke, mockResetSession, setMockTestMode } from './mockIpc';

/**
 * Unified adapter for Tauri IPC commands.
 *
 * In a Tauri environment it delegates to `invoke`; in the browser dev
 * environment (`npm run dev` without Tauri) it switches to the mock
 * implementation so the UI can be developed and reviewed without the domain.
 *
 * Test mode (the `testMode` setting) enables demo data inside the desktop
 * build as well: domain commands are served by the mock, while config and
 * system commands still go to the backend. The flag survives restarts and
 * can always be turned back off.
 */

/**
 * Commands that run for real even in test mode: config (otherwise the
 * flag cannot be saved), environment, opening external links and the
 * clipboard (it must go through Rust, not WebView). In test mode the
 * audit log and the file folder are demo.
 */
const ALWAYS_REAL = new Set([
    'load_config',
    'save_config',
    'app_environment',
    'open_external',
    'open_audit_folder',
    'collect_diagnostics',
    'write_clipboard_text',
    'clear_clipboard_if_current',
]);

/** Whether test mode is active; synced from config. */
let testModeActive = false;

export function setTestModeActive(value: boolean): void {
    testModeActive = value;
    setMockTestMode(value);
}

export function isTestModeActive(): boolean {
    return testModeActive;
}

/**
 * Pure command routing rule: mock or real backend.
 * Extracted for unit tests; outside Tauri (browser dev) everything is
 * served by the mock, as before.
 */
export function shouldUseMock(cmd: string, env: { tauri: boolean; dev: boolean; testMode: boolean }): boolean {
    if (!env.tauri) return env.dev;
    return env.testMode && !ALWAYS_REAL.has(cmd);
}

export async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    const isTauri = system.isTauri();
    if (shouldUseMock(cmd, { tauri: isTauri, dev: import.meta.env.DEV, testMode: testModeActive })) {
        try {
            return await mockInvoke<T>(cmd, args);
        } finally {
            if (isTauri && cmd === 'logout') {
                const { invoke } = await import('@tauri-apps/api/core');
                await invoke('logout');
            }
        }
    }
    if (isTauri) {
        const { invoke } = await import('@tauri-apps/api/core');
        return await invoke<T>(cmd, args);
    }
    throw new Error('Tauri API недоступен, и это не среда разработки.');
}

/**
 * Drops authentication of both transports when test mode switches:
 * the live backend session and the demo session are cleared, so the app
 * returns the user to login under the current data mode.
 */
export async function dropAllSessions(): Promise<void> {
    mockResetSession();
    if (system.isTauri()) {
        try {
            const { invoke } = await import('@tauri-apps/api/core');
            await invoke('logout');
        } catch {
            // Backend may have already exited; still reset the local session.
        }
    }
}

/** Structured backend error ({ code, message }). */
export function isIpcError(value: unknown): value is IpcError {
    return (
        typeof value === 'object' &&
        value !== null &&
        'code' in value &&
        'message' in value &&
        typeof (value as IpcError).code === 'string' &&
        typeof (value as IpcError).message === 'string'
    );
}

/**
 * Normalizes any invoke exception to `{ code, message }`.
 * Unknown code becomes `UNKNOWN`; the message is the string representation.
 */
export function toIpcError(err: unknown): IpcError {
    if (isIpcError(err)) {
        return err;
    }
    if (err instanceof Error) {
        return { code: 'UNKNOWN', message: err.message };
    }
    return { code: 'UNKNOWN', message: String(err) };
}

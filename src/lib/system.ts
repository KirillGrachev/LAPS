/**
 * Normalizes system operations so they work seamlessly both in Tauri
 * (desktop) and in the browser (web dev mode).
 *
 * Privileged actions (opening links, the audit folder) go through backend
 * Rust commands: the frontend has no direct plugin permissions - the main
 * window's capability is limited to window management.
 */
import { tauriInvoke } from './ipc';

/** Flip the CSS reveal class so the hidden window fades in on first paint. */
function revealRoot() {
    document.body.classList.add('app-revealed');
}

export const system = {
    isTauri: () => typeof window !== 'undefined' && Boolean(window.__TAURI_INTERNALS__ || window.__TAURI__),

    /** Show the main window (called by the frontend after hydration). */
    showMainWindow: async () => {
        if (!system.isTauri()) {
            revealRoot();
            return;
        }
        try {
            const { getCurrentWindow } = await import('@tauri-apps/api/window');
            const win = getCurrentWindow();
            await win.show();
            // Reveal only after show() resolves so the fade is actually
            // painted while the window is visible.
            revealRoot();
            await win.setFocus();
        } catch (e) {
            console.warn('Window show failed', e);
        }
    },

    minimizeWindow: async () => {
        try {
            if (system.isTauri()) {
                const { getCurrentWindow } = await import('@tauri-apps/api/window');
                await getCurrentWindow().minimize();
            }
        } catch (e) {
            console.warn('Window minimize failed', e);
        }
    },

    toggleMaximizeWindow: async () => {
        try {
            if (system.isTauri()) {
                const { getCurrentWindow } = await import('@tauri-apps/api/window');
                const win = getCurrentWindow();
                const isMaximized = await win.isMaximized();
                if (isMaximized) {
                    await win.unmaximize();
                } else {
                    await win.maximize();
                }
            }
        } catch (e) {
            console.warn('Window toggleMaximize failed', e);
        }
    },

    closeWindow: async () => {
        try {
            if (system.isTauri()) {
                const { getCurrentWindow } = await import('@tauri-apps/api/window');
                await getCurrentWindow().close();
            }
        } catch (e) {
            console.warn('Window close failed', e);
        }
    },

    /** Open an external URL via the backend (scheme validation, no shell injection). */
    openExternalUrl: async (url: string) => {
        if (system.isTauri()) {
            await tauriInvoke('open_external', { url });
        } else {
            window.open(url, '_blank', 'noopener,noreferrer');
        }
    },

    /** Show the audit log file in the system file explorer. */
    openAuditFolder: async () => {
        if (system.isTauri()) {
            await tauriInvoke('open_audit_folder');
        }
    },

    /** Collects a folder with logs and config for support. */
    collectDiagnostics: async () => {
        if (system.isTauri()) {
            return tauriInvoke<string>('collect_diagnostics');
        }
        return '';
    },
};

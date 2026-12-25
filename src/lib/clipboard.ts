import { tauriInvoke } from './ipc';

/**
 * Clipboard is handled by the backend: Rust (`arboard`) in Tauri, an in-memory
 * mock in browser dev mode. Web Clipboard API is not used, so WebView2 never
 * shows the "site wants to view the clipboard" prompt.
 */
export async function writeClipboardText(text: string): Promise<void> {
    await tauriInvoke('write_clipboard_text', { text });
}

/**
 * Clears the clipboard only if it holds the expected value.
 *
 * In Tauri the comparison runs in Rust: clipboard contents never leave the backend.
 * In browser dev mode the mock compares the value in memory.
 */
export async function clearClipboardIfEquals(expected: string): Promise<boolean> {
    return await tauriInvoke<boolean>('clear_clipboard_if_equals', { expected });
}

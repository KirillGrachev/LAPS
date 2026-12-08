import { tauriInvoke } from './ipc';

/**
 * Буфер обмена обслуживает бэкенд: в Tauri — Rust (`arboard`), в браузерном
 * dev-режиме — in-memory мок. Web Clipboard API не используется, поэтому
 * WebView2 не показывает запрос «сайт хочет просматривать буфер обмена».
 */
export async function writeClipboardText(text: string): Promise<void> {
    await tauriInvoke('write_clipboard_text', { text });
}

/**
 * Очищает буфер, только если там лежит ожидаемое значение.
 *
 * В Tauri сравнение делает Rust: содержимое буфера наружу не уходит.
 * В браузерном dev-режиме мок сравнивает значение в памяти.
 */
export async function clearClipboardIfEquals(expected: string): Promise<boolean> {
    return await tauriInvoke<boolean>('clear_clipboard_if_equals', { expected });
}

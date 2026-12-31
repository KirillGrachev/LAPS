import { tauriInvoke } from './ipc';

export interface ClipboardReceipt {
    ticket: string;
    clearSeconds: number;
}

let lastTicket: string | null = null;
let highestTicket = 0n;

/** Backend owns the expiry; no plaintext is retained in a frontend timer. */
export async function writeClipboardText(text: string): Promise<ClipboardReceipt> {
    const receipt = await tauriInvoke<ClipboardReceipt>('write_clipboard_text', { text });
    const ticket = BigInt(receipt.ticket);
    if (ticket > highestTicket) {
        highestTicket = ticket;
        lastTicket = receipt.ticket;
    }
    return receipt;
}

export async function clearClipboardIfCurrent(ticket: string): Promise<boolean> {
    const cleared = await tauriInvoke<boolean>('clear_clipboard_if_current', { ticket });
    if (lastTicket === ticket) lastTicket = null;
    return cleared;
}

export async function clearLastClipboard(): Promise<boolean> {
    return lastTicket === null ? false : clearClipboardIfCurrent(lastTicket);
}

import { describe, expect, it, vi } from 'vitest';

import { mockInvoke, mockResetSession, setMockTestMode } from '../mockIpc';
import type { SessionInfo } from '../../types';

describe('mockIpc: вход в тестовом режиме', () => {
    it('пускает с пустыми учётными данными', async () => {
        mockResetSession();
        setMockTestMode(true);

        const session = await mockInvoke<SessionInfo>('login', {
            account: '',
            password: '',
            sso: false,
        });

        expect(session.actor).toContain('MOCK');
        expect(session.integrated).toBe(false);
    });

    it('в обычном режиме требует учётную запись', async () => {
        mockResetSession();
        setMockTestMode(false);

        await expect(mockInvoke('login', { account: '', password: '', sso: false })).rejects.toMatchObject({
            code: 'VALIDATION',
        });
    });
});

describe('mock clipboard lease', () => {
    it('expires the current copy, rejects stale receipts, and survives component lifetime', async () => {
        vi.useFakeTimers();
        try {
            const invoke = async <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
                const pending = mockInvoke<T>(cmd, args);
                await vi.advanceTimersByTimeAsync(350);
                return await pending;
            };
            mockResetSession();
            localStorage.removeItem('kmaruda-laps-mock-config');
            const old = await invoke<{ ticket: string }>('write_clipboard_text', { text: 'synthetic' });
            vi.advanceTimersByTime(20000);
            const current = await invoke<{ ticket: string }>('write_clipboard_text', { text: 'synthetic' });
            expect(await invoke('clear_clipboard_if_current', { ticket: old.ticket })).toBe(false);
            vi.advanceTimersByTime(10000);
            expect(await invoke('clear_clipboard_if_current', { ticket: current.ticket })).toBe(true);
            const expiring = await invoke<{ ticket: string }>('write_clipboard_text', { text: 'synthetic' });
            vi.advanceTimersByTime(30000);
            expect(await invoke('clear_clipboard_if_current', { ticket: expiring.ticket })).toBe(false);
        } finally {
            mockResetSession();
            vi.useRealTimers();
        }
    });
});

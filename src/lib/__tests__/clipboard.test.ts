import { describe, expect, it, vi } from 'vitest';

const { invoke } = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock('../ipc', () => ({ tauriInvoke: invoke }));

describe('clipboard receipt tracking', () => {
    it('never restores an older receipt when copies resolve out of order', async () => {
        vi.resetModules();
        const { writeClipboardText, clearLastClipboard } = await import('../clipboard');
        let resolveOld!: (value: { ticket: string; clearSeconds: number }) => void;
        invoke
            .mockImplementationOnce(
                () =>
                    new Promise((resolve) => {
                        resolveOld = resolve;
                    }),
            )
            .mockResolvedValueOnce({ ticket: '2', clearSeconds: 30 })
            .mockResolvedValueOnce(true);
        const first = writeClipboardText('synthetic');
        await writeClipboardText('synthetic');
        expect(await clearLastClipboard()).toBe(true);
        resolveOld({ ticket: '1', clearSeconds: 30 });
        await first;
        expect(await clearLastClipboard()).toBe(false);
        expect(invoke).toHaveBeenLastCalledWith('clear_clipboard_if_current', { ticket: '2' });
        invoke.mockReset();
    });
});

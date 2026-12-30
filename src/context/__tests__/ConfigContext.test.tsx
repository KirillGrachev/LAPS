import type { PropsWithChildren } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';

const ipc = vi.hoisted(() => ({ invoke: vi.fn(), mode: vi.fn() }));
vi.mock('../../lib/ipc', () => ({
    tauriInvoke: ipc.invoke,
    setTestModeActive: ipc.mode,
    toIpcError: (err: unknown) => ({ code: 'TEST', message: String(err) }),
}));
vi.mock('../../i18n/index.tsx', () => ({ applyLanguage: vi.fn(), t: (key: string) => key }));
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

import { ConfigProvider, useConfig } from '../ConfigContext';
import type { AppConfig, SaveConfigRequest } from '../../types';

const initial: AppConfig = {
    schemaVersion: 1,
    theme: 'system',
    language: 'en',
    ldapUrl: '',
    baseDn: '',
    useStartTls: false,
    allowInvalidTls: false,
    auditEnabled: true,
    clipboardClearSeconds: 30,
    testMode: false,
};
const updated: AppConfig = { ...initial, testMode: true };
const request: SaveConfigRequest = updated;

function deferred<T>() {
    let resolve!: (value: T) => void;
    let reject!: (reason: unknown) => void;
    const promise = new Promise<T>((res, rej) => {
        resolve = res;
        reject = rej;
    });
    return { promise, resolve, reject };
}

const wrapper = ({ children }: PropsWithChildren) => <ConfigProvider>{children}</ConfigProvider>;

beforeEach(() => {
    ipc.invoke.mockReset();
    ipc.mode.mockReset();
});
afterEach(cleanup);

describe('ConfigProvider', () => {
    it('does not read stale config while a save is still in flight', async () => {
        const save = deferred<AppConfig>();
        const reload = deferred<AppConfig>();
        ipc.invoke.mockResolvedValueOnce(initial).mockReturnValueOnce(save.promise).mockReturnValueOnce(reload.promise);
        const { result } = renderHook(useConfig, { wrapper });
        await waitFor(() => expect(result.current.isLoaded).toBe(true));

        let saving!: Promise<AppConfig | null>;
        let refreshing!: Promise<void>;
        await act(async () => {
            saving = result.current.saveConfig(request);
        });
        expect(ipc.invoke).toHaveBeenLastCalledWith('save_config', { config: request });
        await act(async () => {
            refreshing = result.current.refresh();
        });
        expect(ipc.invoke).toHaveBeenCalledTimes(2);

        await act(async () => {
            save.resolve(updated);
            await saving;
        });
        expect(ipc.invoke).toHaveBeenLastCalledWith('load_config');
        await act(async () => {
            reload.resolve(updated);
            await refreshing;
        });
        expect(result.current.config.testMode).toBe(true);
        expect(ipc.mode).toHaveBeenLastCalledWith(true);
    });

    it('serializes a pending initial load before a newer save', async () => {
        const load = deferred<AppConfig>();
        const save = deferred<AppConfig>();
        ipc.invoke.mockReturnValueOnce(load.promise).mockReturnValueOnce(save.promise);
        const { result } = renderHook(useConfig, { wrapper });
        await waitFor(() => expect(ipc.invoke).toHaveBeenCalledTimes(1));

        let saving!: Promise<AppConfig | null>;
        await act(async () => {
            saving = result.current.saveConfig(request);
        });
        expect(ipc.invoke).toHaveBeenCalledTimes(1);

        await act(async () => {
            load.resolve(initial);
        });
        expect(ipc.invoke).toHaveBeenLastCalledWith('save_config', { config: request });
        await act(async () => {
            save.resolve(updated);
            await saving;
        });
        expect(result.current.config.testMode).toBe(true);
        expect(ipc.mode).toHaveBeenLastCalledWith(true);
    });

    it('a rejected save does not poison subsequent operations', async () => {
        ipc.invoke
            .mockResolvedValueOnce(initial)
            .mockRejectedValueOnce(new Error('synthetic'))
            .mockResolvedValueOnce(updated);
        const { result } = renderHook(useConfig, { wrapper });
        await waitFor(() => expect(result.current.isLoaded).toBe(true));
        await act(async () => expect(await result.current.saveConfig(request)).toBeNull());
        expect(result.current.config).toEqual(initial);
        expect(ipc.mode).toHaveBeenLastCalledWith(false);
        await act(async () => expect(await result.current.saveConfig(request)).toEqual(updated));
        expect(result.current.config).toEqual(updated);
    });
});

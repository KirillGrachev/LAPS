import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';

const ipc = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock('../../lib/ipc', () => ({
    tauriInvoke: ipc.invoke,
    toIpcError: (err: unknown) => ({ code: 'TEST', message: String(err) }),
}));
vi.mock('../../lib/system', () => ({ system: { openAuditFolder: vi.fn() } }));

import { useAuditLogs, AUDIT_PAGE_SIZE } from '../useAuditLogs';
import type { AuditEvent, AuditPage } from '../../types';

const first: AuditEvent = {
    ts: '2030-01-01T10:00:00Z',
    actor: 'synthetic',
    action: 'login',
    target: 'fixture',
    code: 'OK',
};
const second: AuditEvent = { ...first, ts: '2030-01-01T09:00:00Z' };

function deferred<T>() {
    let resolve!: (value: T) => void;
    let reject!: (reason: unknown) => void;
    const promise = new Promise<T>((res, rej) => {
        resolve = res;
        reject = rej;
    });
    return { promise, resolve, reject };
}

beforeEach(() => {
    ipc.invoke.mockReset();
});
afterEach(cleanup);

describe('useAuditLogs', () => {
    it('coalesces repeated in-flight refreshes of the same audit page', async () => {
        const pending = deferred<AuditPage>();
        ipc.invoke.mockReturnValue(pending.promise);
        const { result } = renderHook(useAuditLogs);
        await waitFor(() => expect(ipc.invoke).toHaveBeenCalledTimes(1));
        await act(async () => {
            void result.current.refresh();
            void result.current.refresh();
        });
        expect(ipc.invoke).toHaveBeenCalledTimes(1);
        await act(async () => pending.resolve({ entries: [first], total: 1 }));
        expect(result.current.logs).toEqual([first]);
        expect(result.current.isLoading).toBe(false);
        ipc.invoke.mockResolvedValueOnce({ entries: [second], total: 1 });
        await act(async () => result.current.refresh());
        expect(ipc.invoke).toHaveBeenCalledTimes(2);
        expect(result.current.logs).toEqual([second]);
    });

    it('does not present a previous page as the current page on error', async () => {
        ipc.invoke.mockResolvedValueOnce({ entries: [first], total: 20 }).mockRejectedValueOnce(new Error('synthetic'));
        const { result } = renderHook(useAuditLogs);
        await waitFor(() => expect(result.current.logs).toEqual([first]));
        await act(async () => result.current.setPage(1));
        await waitFor(() => expect(result.current.isLoading).toBe(false));
        expect(ipc.invoke).toHaveBeenLastCalledWith('list_audit', { limit: AUDIT_PAGE_SIZE, offset: AUDIT_PAGE_SIZE });
        expect(result.current.page).toBe(1);
        expect(result.current.error).toContain('synthetic');
        expect(result.current.logs).toEqual([]);
    });

    it('keeps the most recent page when an older request settles later', async () => {
        const older = deferred<AuditPage>();
        const newer = deferred<AuditPage>();
        ipc.invoke.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise);
        const { result } = renderHook(useAuditLogs);
        await waitFor(() => expect(ipc.invoke).toHaveBeenCalledTimes(1));
        await act(async () => result.current.setPage(1));
        await waitFor(() => expect(ipc.invoke).toHaveBeenCalledTimes(2));
        await act(async () => newer.resolve({ entries: [second], total: 20 }));
        await act(async () => older.resolve({ entries: [first], total: 20 }));
        expect(result.current.logs).toEqual([second]);
        expect(result.current.page).toBe(1);
    });

    it('does not release the latest in-flight slot when an older page rejects', async () => {
        const older = deferred<AuditPage>();
        const newer = deferred<AuditPage>();
        ipc.invoke.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise);
        const { result } = renderHook(useAuditLogs);
        await waitFor(() => expect(ipc.invoke).toHaveBeenCalledTimes(1));
        await act(async () => result.current.setPage(1));
        await waitFor(() => expect(ipc.invoke).toHaveBeenCalledTimes(2));

        await act(async () => older.reject(new Error('older request')));
        expect(result.current.isLoading).toBe(true);
        expect(result.current.error).toBeNull();
        await act(async () => {
            void result.current.refresh();
        });
        expect(ipc.invoke).toHaveBeenCalledTimes(2);
        await act(async () => newer.resolve({ entries: [second], total: 20 }));
        expect(result.current.isLoading).toBe(false);
        expect(result.current.logs).toEqual([second]);
    });

    it('can retry a failed page and falls back when a page no longer exists', async () => {
        ipc.invoke
            .mockResolvedValueOnce({ entries: [first], total: 20 })
            .mockRejectedValueOnce(new Error('synthetic'))
            .mockResolvedValueOnce({ entries: [], total: 1 })
            .mockResolvedValueOnce({ entries: [second], total: 1 });
        const { result } = renderHook(useAuditLogs);
        await waitFor(() => expect(result.current.logs).toEqual([first]));
        await act(async () => result.current.setPage(1));
        await waitFor(() => expect(result.current.error).toContain('synthetic'));
        await act(async () => result.current.refresh());
        await waitFor(() => expect(result.current.logs).toEqual([second]));
        expect(result.current.page).toBe(0);
        expect(result.current.error).toBeNull();
        expect(result.current.isLoading).toBe(false);
        expect(ipc.invoke).toHaveBeenCalledTimes(4);
    });

    it('keeps the requested offset and clears old rows on a bounded-page error', async () => {
        ipc.invoke
            .mockResolvedValueOnce({ entries: [first], total: 20 })
            .mockRejectedValueOnce(new Error('AUDIT_PAGE_TOO_LARGE'))
            .mockResolvedValueOnce({ entries: [second], total: 20 });
        const { result } = renderHook(useAuditLogs);
        await waitFor(() => expect(result.current.logs).toEqual([first]));
        await act(async () => result.current.setPage(1));
        await waitFor(() => expect(result.current.error).toContain('AUDIT_PAGE_TOO_LARGE'));
        expect(result.current.logs).toEqual([]);
        expect(result.current.page).toBe(1);
        await act(async () => result.current.refresh());
        expect(ipc.invoke).toHaveBeenLastCalledWith('list_audit', { limit: AUDIT_PAGE_SIZE, offset: AUDIT_PAGE_SIZE });
        expect(result.current.logs).toEqual([second]);
        expect(result.current.error).toBeNull();
    });

    it('marks readable partial history and clears the warning after a successful retry', async () => {
        ipc.invoke
            .mockResolvedValueOnce({ entries: [first], total: 1, incomplete: true })
            .mockResolvedValueOnce({ entries: [second], total: 1, incomplete: false });
        const { result } = renderHook(useAuditLogs);
        await waitFor(() => expect(result.current.incomplete).toBe(true));
        expect(result.current.logs).toEqual([first]);
        expect(result.current.error).toBeNull();
        await act(async () => result.current.refresh());
        expect(result.current.incomplete).toBe(false);
        expect(result.current.logs).toEqual([second]);
    });
});

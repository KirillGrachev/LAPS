import { act, cleanup, render } from '@testing-library/react';
import { useLayoutEffect } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { LapsInfo, SessionInfo } from '../../types';
import { SearchProvider } from '../../context/SearchContext';
import { useLapsSearch } from '../useLapsSearch';

const ipc = vi.hoisted(() => ({ invoke: vi.fn() }));
const clipboard = vi.hoisted(() => ({
    write: vi.fn(),
    clearLast: vi.fn(),
    clearCurrent: vi.fn(),
}));
const notification = vi.hoisted(() => ({
    error: vi.fn(),
    success: vi.fn(),
    info: vi.fn(),
    warning: vi.fn(),
    dismiss: vi.fn(),
}));
const auth = vi.hoisted(() => ({ requireReauth: vi.fn() }));
let session: SessionInfo | null;
let connectionKey: string;
vi.mock('../../lib/ipc', () => ({ tauriInvoke: ipc.invoke, toIpcError: (error: unknown) => error }));
vi.mock('../../lib/clipboard', () => ({
    writeClipboardText: clipboard.write,
    clearLastClipboard: clipboard.clearLast,
    clearClipboardIfCurrent: clipboard.clearCurrent,
}));
vi.mock('sonner', () => ({ toast: notification }));
vi.mock('../../context/ConfigContext', () => ({ useConfig: () => ({ config: { clipboardClearSeconds: 30 } }) }));
vi.mock('../../context/SessionContext', () => ({
    useSession: () => ({ session, checking: false, connectionKey, requireReauth: auth.requireReauth }),
}));
vi.mock('../../i18n/index.tsx', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock('../useErrorHandler', () => ({ useErrorHandler: () => ({ getMessage: () => 'synthetic error' }) }));

function deferred<T>() {
    let resolve!: (value: T) => void;
    let reject!: (reason: unknown) => void;
    const promise = new Promise<T>((res, rej) => {
        resolve = res;
        reject = rej;
    });
    return { promise, resolve, reject };
}

function fixture(host: string): LapsInfo {
    return {
        dn: `CN=${host},DC=demo,DC=test`,
        computerName: host,
        dnsHostName: null,
        operatingSystem: null,
        flavor: 'legacy',
        accountName: null,
        password: `SYNTHETIC-DEMO-NOT-A-CREDENTIAL-${host}`,
        updatedAt: null,
        expiresAt: null,
        decrypted: false,
        legacyPresent: true,
        windowsPlainPresent: false,
        encryptedPresent: false,
        rotationPossible: true,
    };
}

let active: ReturnType<typeof useLapsSearch>;
function SearchProbe() {
    const value = useLapsSearch();
    useLayoutEffect(() => {
        active = value;
    }, [value]);
    return null;
}
function view(show = true, key = 'tab-a') {
    return <SearchProvider>{show ? <SearchProbe key={key} /> : null}</SearchProvider>;
}

beforeEach(() => {
    session = { actor: 'synthetic actor', integrated: true };
    connectionKey = 'policy-a';
    ipc.invoke.mockReset();
    clipboard.write.mockReset();
    clipboard.clearLast.mockReset().mockResolvedValue(false);
    clipboard.clearCurrent.mockReset().mockResolvedValue(true);
    auth.requireReauth.mockReset();
    Object.values(notification).forEach((mock) => mock.mockReset());
});
afterEach(cleanup);

async function lookup(host: string) {
    ipc.invoke.mockResolvedValueOnce(fixture(host));
    await act(async () => active.handleSearch(host));
}

describe('shared search operation lifecycle', () => {
    it('clears the previous card and rejects competing search, rotation and copy synchronously', async () => {
        render(view());
        await lookup('DEMO-A');
        const previous = active;
        const pending = deferred<LapsInfo>();
        ipc.invoke.mockReturnValueOnce(pending.promise);
        let first!: Promise<void>;
        act(() => {
            first = previous.handleSearch('DEMO-B');
            // Same render's stale handlers must not bypass the ref-based lock.
            void previous.handleRotate('now');
            void previous.handleSearch('DEMO-C');
        });
        expect(active.result).toBeNull();
        expect(active.isSearching).toBe(true);
        expect(active.lastSearchQuery).toBe('DEMO-B');
        expect(await previous.copyPassword()).toBe(false);
        expect(clipboard.write).not.toHaveBeenCalled();
        expect(ipc.invoke).toHaveBeenCalledTimes(2);
        await act(async () => {
            pending.resolve(fixture('DEMO-B'));
            await first;
        });
        expect(active.result?.computerName).toBe('DEMO-B');
        expect(active.isSearching).toBe(false);
        expect(active.isRotating).toBe(false);
    });

    it('shares request ownership across tab remount and cannot publish or finish a superseded request', async () => {
        const { rerender } = render(view());
        const old = deferred<LapsInfo>();
        ipc.invoke.mockReturnValueOnce(old.promise);
        let first!: Promise<void>;
        act(() => {
            first = active.handleSearch('DEMO-A');
        });
        rerender(view(false));
        rerender(view(true, 'tab-b'));
        expect(active.isSearching).toBe(true);
        await act(async () => active.handleSearch('DEMO-B'));
        expect(ipc.invoke).toHaveBeenCalledTimes(1);
        act(() => active.clearResult());
        const next = deferred<LapsInfo>();
        ipc.invoke.mockReturnValueOnce(next.promise);
        let second!: Promise<void>;
        act(() => {
            second = active.handleSearch('DEMO-B');
        });
        await act(async () => {
            old.resolve(fixture('DEMO-A'));
            await first;
        });
        expect(active.result).toBeNull();
        expect(active.isSearching).toBe(true);
        await act(async () => {
            next.resolve(fixture('DEMO-B'));
            await second;
        });
        expect(active.result?.computerName).toBe('DEMO-B');
        expect(active.isSearching).toBe(false);
    });

    it('does not resurrect a cleared password or report stale failures after session/policy changes', async () => {
        const { rerender } = render(view());
        const old = deferred<LapsInfo>();
        ipc.invoke.mockReturnValueOnce(old.promise);
        let first!: Promise<void>;
        act(() => {
            first = active.handleSearch('DEMO-A');
        });
        session = null;
        rerender(view(false));
        session = { actor: 'another synthetic actor', integrated: true };
        connectionKey = 'policy-b';
        rerender(view(true, 'tab-b'));
        await lookup('DEMO-B');
        await act(async () => {
            old.reject({ code: 'NOT_AUTHENTICATED', message: 'synthetic stale error' });
            await first;
        });
        expect(active.result?.computerName).toBe('DEMO-B');
        expect(active.error).toBeNull();
        expect(auth.requireReauth).not.toHaveBeenCalled();
        expect(notification.error).not.toHaveBeenCalled();
    });

    it('keeps a normal in-flight search through tab remount when it was not cleared', async () => {
        const { rerender } = render(view());
        const pending = deferred<LapsInfo>();
        ipc.invoke.mockReturnValueOnce(pending.promise);
        let first!: Promise<void>;
        act(() => {
            first = active.handleSearch('DEMO-A');
        });
        rerender(view(false));
        rerender(view(true, 'tab-b'));
        expect(active.isSearching).toBe(true);
        await act(async () => {
            pending.resolve(fixture('DEMO-A'));
            await first;
        });
        expect(active.result?.computerName).toBe('DEMO-A');
        expect(active.isSearching).toBe(false);
    });

    it('clears only the late copy receipt after clear/remount, without auditing under a new card', async () => {
        const { rerender } = render(view());
        await lookup('DEMO-A');
        const pending = deferred<{ ticket: string; clearSeconds: number }>();
        clipboard.write.mockReturnValueOnce(pending.promise);
        const copying = active.copyPassword();
        rerender(view(false));
        rerender(view(true, 'tab-b'));
        act(() => active.clearResult());
        await lookup('DEMO-B');
        await act(async () => {
            pending.resolve({ ticket: '42', clearSeconds: 30 });
            expect(await copying).toBe(false);
        });
        expect(clipboard.clearCurrent).toHaveBeenCalledWith('42');
        expect(ipc.invoke).not.toHaveBeenCalledWith('note_password_copied', expect.anything());
        expect(active.result?.computerName).toBe('DEMO-B');
    });

    it('ignores a cleared rotation completion without changing a newer lookup or reporting success', async () => {
        const { rerender } = render(view());
        await lookup('DEMO-A');
        const old = deferred<LapsInfo>();
        ipc.invoke.mockReturnValueOnce(old.promise);
        let rotating!: Promise<void>;
        act(() => {
            rotating = active.handleRotate('now');
        });
        rerender(view(false));
        rerender(view(true, 'tab-b'));
        act(() => active.clearResult());
        const next = deferred<LapsInfo>();
        ipc.invoke.mockReturnValueOnce(next.promise);
        let searching!: Promise<void>;
        act(() => {
            searching = active.handleSearch('DEMO-B');
        });
        await act(async () => {
            old.resolve(fixture('DEMO-A'));
            await rotating;
        });
        expect(active.isSearching).toBe(true);
        expect(active.isRotating).toBe(false);
        expect(active.result).toBeNull();
        expect(notification.success).not.toHaveBeenCalled();
        await act(async () => {
            next.resolve(fixture('DEMO-B'));
            await searching;
        });
        expect(active.result?.computerName).toBe('DEMO-B');
        expect(active.isSearching).toBe(false);
    });

    it('keeps normal copy audit behavior and clears stale results on an invalid new query', async () => {
        render(view());
        await lookup('DEMO-A');
        clipboard.write.mockResolvedValueOnce({ ticket: '7', clearSeconds: 30 });
        ipc.invoke.mockResolvedValueOnce(undefined);
        expect(await active.copyPassword()).toBe(true);
        expect(ipc.invoke).toHaveBeenLastCalledWith('note_password_copied', { computerName: 'DEMO-A' });
        const previous = active;
        await act(async () => active.handleSearch('not a valid query'));
        expect(active.result).toBeNull();
        expect(active.error).toBeTruthy();
        expect(await previous.copyPassword()).toBe(false);
        expect(clipboard.write).toHaveBeenCalledTimes(1);
        expect(active.isSearching).toBe(false);
    });

    it('preserves normal rotation and rejects a concurrent search without leaving a busy flag', async () => {
        render(view());
        await lookup('DEMO-A');
        const pending = deferred<LapsInfo>();
        ipc.invoke.mockReturnValueOnce(pending.promise);
        const previous = active;
        let rotating!: Promise<void>;
        act(() => {
            rotating = previous.handleRotate('now');
            void previous.handleSearch('DEMO-B');
        });
        expect(active.isRotating).toBe(true);
        expect(active.isSearching).toBe(false);
        expect(active.rotationKind).toBe('now');
        expect(ipc.invoke).toHaveBeenCalledTimes(2);
        await act(async () => {
            pending.resolve(fixture('DEMO-A'));
            await rotating;
        });
        expect(active.isRotating).toBe(false);
        expect(active.isSearching).toBe(false);
        expect(active.rotationKind).toBeNull();
        expect(active.result?.computerName).toBe('DEMO-A');
    });
});

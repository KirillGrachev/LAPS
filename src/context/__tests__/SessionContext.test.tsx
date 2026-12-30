import type { PropsWithChildren } from 'react';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AppConfig, SessionInfo } from '../../types';
import { SessionProvider, useSession } from '../SessionContext';

const ipc = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock('../../lib/ipc', () => ({ tauriInvoke: ipc.invoke }));
let config: AppConfig;
vi.mock('../ConfigContext', () => ({ useConfig: () => ({ config, isLoaded: true }) }));

const fixture: AppConfig = {
    schemaVersion: 1,
    theme: 'system',
    language: 'en',
    ldapUrl: 'ldaps://dc.demo.test',
    baseDn: 'DC=demo,DC=test',
    useStartTls: false,
    allowInvalidTls: false,
    auditEnabled: true,
    clipboardClearSeconds: 30,
    testMode: false,
};
const session: SessionInfo = { actor: 'synthetic actor', integrated: true };
const wrapper = ({ children }: PropsWithChildren) => <SessionProvider>{children}</SessionProvider>;

beforeEach(() => {
    config = { ...fixture };
    ipc.invoke.mockReset().mockResolvedValue(null);
});
afterEach(cleanup);

describe('SessionProvider connection identity', () => {
    it('requires reauthentication when the native session is revoked', async () => {
        const { result, rerender } = renderHook(useSession, { wrapper });
        await waitFor(() => expect(result.current.checking).toBe(false));
        act(() => result.current.setSession(session));
        config = { ...config, ldapUrl: 'ldaps://other.demo.test' };
        rerender();
        await waitFor(() => expect(result.current.session).toBeNull());
        expect(ipc.invoke).toHaveBeenLastCalledWith('session_status');
    });

    it('does not recheck when only local preferences change', async () => {
        const { result, rerender } = renderHook(useSession, { wrapper });
        await waitFor(() => expect(result.current.checking).toBe(false));
        act(() => result.current.setSession(session));
        const originalPolicy = result.current.connectionKey;
        config = { ...config, theme: 'dark', clipboardClearSeconds: 42, useStartTls: true };
        rerender();
        expect(result.current.session).toEqual(session);
        expect(ipc.invoke).toHaveBeenCalledTimes(1);
        expect(result.current.connectionKey).toBe(originalPolicy);
    });
});

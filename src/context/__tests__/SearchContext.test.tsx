import type { PropsWithChildren } from 'react';
import { act, cleanup, renderHook } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { LapsInfo, SessionInfo } from '../../types';
import { SearchProvider, useSearchContext } from '../SearchContext';

let session: SessionInfo | null;
let connectionKey = 'policy-a';
vi.mock('../SessionContext', () => ({ useSession: () => ({ session, checking: false, connectionKey }) }));
vi.mock('../../lib/clipboard', () => ({ clearClipboardIfEquals: vi.fn().mockResolvedValue(false) }));

const wrapper = ({ children }: PropsWithChildren) => <SearchProvider>{children}</SearchProvider>;
afterEach(cleanup);

describe('SearchProvider session epoch', () => {
    it('invalidates captured epochs and resets pending flags across logout and login', () => {
        session = { actor: 'synthetic actor', integrated: true };
        connectionKey = 'policy-a';
        const { result, rerender } = renderHook(useSearchContext, { wrapper });
        const oldEpoch = result.current.getSessionEpoch;
        const previous = oldEpoch();
        act(() => {
            result.current.setIsSearching(true);
            result.current.setIsRotating(true);
            result.current.setRotationKind('now');
            result.current.setLastSearchQuery('synthetic-host');
        });
        session = null;
        rerender();
        expect(oldEpoch()).not.toBe(previous);
        expect(result.current.isSearching).toBe(false);
        expect(result.current.isRotating).toBe(false);
        expect(result.current.rotationKind).toBeNull();
        expect(result.current.lastSearchQuery).toBe('');
        const logoutEpoch = oldEpoch();
        session = { actor: 'another synthetic actor', integrated: true };
        rerender();
        expect(oldEpoch()).not.toBe(logoutEpoch);
    });

    it('clears a displayed result immediately on a committed policy change before session status resolves', () => {
        session = { actor: 'synthetic actor', integrated: true };
        connectionKey = 'policy-a';
        const { result, rerender } = renderHook(useSearchContext, { wrapper });
        const oldEpoch = result.current.getSessionEpoch;
        const previous = oldEpoch();
        const fixture: LapsInfo = {
            dn: 'CN=synthetic-host,DC=demo,DC=test',
            computerName: 'synthetic-host',
            dnsHostName: null,
            operatingSystem: null,
            flavor: 'legacy',
            accountName: null,
            password: 'SYNTHETIC-DEMO-NOT-A-CREDENTIAL',
            updatedAt: null,
            expiresAt: null,
            decrypted: false,
            legacyPresent: true,
            windowsPlainPresent: false,
            encryptedPresent: false,
            rotationPossible: true,
        };
        act(() => {
            result.current.setResult(fixture);
            result.current.setIsSearching(true);
        });
        connectionKey = 'policy-b';
        rerender();
        // The native recheck can still be pending; the old session object is unchanged.
        expect(result.current.result).toBeNull();
        expect(result.current.isSearching).toBe(false);
        expect(oldEpoch()).not.toBe(previous);
    });
});

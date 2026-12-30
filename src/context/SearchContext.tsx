import { createContext, useCallback, useContext, useLayoutEffect, useRef, useState, ReactNode } from 'react';
import type { LapsInfo } from '../types';
import { useSession } from './SessionContext';
import { clearClipboardIfEquals } from '../lib/clipboard';

interface SearchContextType {
    isSearching: boolean;
    setIsSearching: (val: boolean) => void;
    isRotating: boolean;
    setIsRotating: (val: boolean) => void;
    /** Last expiration-reset kind, so the two buttons have separate indicators. */
    rotationKind: 'now' | 'at' | null;
    setRotationKind: (val: 'now' | 'at' | null) => void;
    result: LapsInfo | null;
    setResult: (val: LapsInfo | null) => void;
    error: string | null;
    setError: (val: string | null) => void;
    lastSearchQuery: string;
    setLastSearchQuery: (val: string) => void;
    /** Session epoch: grows on logout so late responses cannot bring the card back. */
    getSessionEpoch: () => number;
}

const SearchContext = createContext<SearchContextType | undefined>(undefined);

export function SearchProvider({ children }: { children: ReactNode }) {
    const [isSearching, setIsSearching] = useState(false);
    const [isRotating, setIsRotating] = useState(false);
    const [rotationKind, setRotationKind] = useState<'now' | 'at' | null>(null);
    const [result, setResult] = useState<LapsInfo | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [lastSearchQuery, setLastSearchQuery] = useState('');
    const { session, checking, connectionKey } = useSession();
    const sessionEpoch = useRef(0);
    const previousSession = useRef(session);
    const previousConnection = useRef(connectionKey);
    const getSessionEpoch = useCallback(() => sessionEpoch.current, []);

    /**
     * Clear passwords and pending requests on logout or committed connection policy changes.
     * `checking` guards against clearing at startup while the status is still unknown.
     */
    useLayoutEffect(() => {
        const changed = previousSession.current !== session;
        const wasAuthenticated = previousSession.current !== null;
        const policyChanged =
            previousConnection.current !== null &&
            connectionKey !== null &&
            previousConnection.current !== connectionKey;
        previousSession.current = session;
        previousConnection.current = connectionKey;
        if (changed || policyChanged) sessionEpoch.current += 1;
        if (checking || (session && !policyChanged && !(changed && wasAuthenticated))) return;
        const password = result?.password;
        setIsSearching(false);
        setIsRotating(false);
        setRotationKind(null);
        if (password) {
            void clearClipboardIfEquals(password).catch(() => {
                // Clipboard may be unavailable - this is best effort.
            });
        }
        setResult(null);
        setError(null);
        setLastSearchQuery('');
    }, [checking, session, connectionKey, result?.password]);

    return (
        <SearchContext.Provider
            value={{
                isSearching,
                setIsSearching,
                isRotating,
                setIsRotating,
                rotationKind,
                setRotationKind,
                result,
                setResult,
                error,
                setError,
                lastSearchQuery,
                setLastSearchQuery,
                getSessionEpoch,
            }}
        >
            {children}
        </SearchContext.Provider>
    );
}

export function useSearchContext() {
    const context = useContext(SearchContext);
    if (context === undefined) {
        throw new Error('useSearchContext must be used within a SearchProvider');
    }
    return context;
}

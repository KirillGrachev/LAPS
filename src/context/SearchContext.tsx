import { createContext, useCallback, useContext, useLayoutEffect, useRef, useState, ReactNode } from 'react';
import type { LapsInfo } from '../types';
import { useSession } from './SessionContext';
import { clearLastClipboard } from '../lib/clipboard';

type OperationKind = 'search' | 'now' | 'at';

interface SearchContextType {
    isSearching: boolean;
    isRotating: boolean;
    /** Last expiration-reset kind, so the two buttons have separate indicators. */
    rotationKind: 'now' | 'at' | null;
    result: LapsInfo | null;
    setResult: (val: LapsInfo | null) => void;
    getCurrentResult: () => LapsInfo | null;
    beginOperation: (kind: OperationKind) => number | null;
    finishOperation: (token: number) => void;
    isOperationCurrent: (token: number) => boolean;
    isOperationActive: () => boolean;
    invalidateRequests: () => void;
    getRequestGeneration: () => number;
    error: string | null;
    setError: (val: string | null) => void;
    lastSearchQuery: string;
    setLastSearchQuery: (val: string) => void;
    /** Session epoch: grows on logout so late responses cannot bring the card back. */
    getSessionEpoch: () => number;
}

const SearchContext = createContext<SearchContextType | undefined>(undefined);

export function SearchProvider({ children }: { children: ReactNode }) {
    const [operation, setOperation] = useState<OperationKind | null>(null);
    const requestGeneration = useRef(0);
    const activeOperation = useRef<number | null>(null);
    const [result, setResultState] = useState<LapsInfo | null>(null);
    const currentResult = useRef<LapsInfo | null>(null);
    const setResult = useCallback((value: LapsInfo | null) => {
        currentResult.current = value;
        setResultState(value);
    }, []);
    const getCurrentResult = useCallback(() => currentResult.current, []);
    const getRequestGeneration = useCallback(() => requestGeneration.current, []);
    const isOperationActive = useCallback(() => activeOperation.current !== null, []);
    const isOperationCurrent = useCallback((token: number) => activeOperation.current === token, []);
    const beginOperation = useCallback((kind: OperationKind) => {
        if (activeOperation.current !== null) return null;
        const token = ++requestGeneration.current;
        activeOperation.current = token;
        setOperation(kind);
        return token;
    }, []);
    const finishOperation = useCallback((token: number) => {
        if (activeOperation.current !== token) return;
        activeOperation.current = null;
        setOperation(null);
    }, []);
    const invalidateRequests = useCallback(() => {
        requestGeneration.current += 1;
        activeOperation.current = null;
        setOperation(null);
    }, []);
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
        invalidateRequests();
        void clearLastClipboard().catch(() => {
            // Backend retains the lease and retries failed cleanup.
        });
        setResult(null);
        setError(null);
        setLastSearchQuery('');
    }, [checking, session, connectionKey, invalidateRequests, setResult]);

    return (
        <SearchContext.Provider
            value={{
                isSearching: operation === 'search',
                isRotating: operation === 'now' || operation === 'at',
                rotationKind: operation === 'now' || operation === 'at' ? operation : null,
                result,
                setResult,
                getCurrentResult,
                beginOperation,
                finishOperation,
                isOperationCurrent,
                isOperationActive,
                invalidateRequests,
                getRequestGeneration,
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

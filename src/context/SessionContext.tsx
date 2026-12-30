import { createContext, useCallback, useContext, useEffect, useRef, useState, ReactNode } from 'react';
import type { SessionInfo } from '../types';
import { tauriInvoke } from '../lib/ipc';
import { useConfig } from './ConfigContext';

interface SessionContextType {
    session: SessionInfo | null;
    /** true until the session status is fetched at startup. */
    checking: boolean;
    /** Committed connection policy; null until configuration has loaded. */
    connectionKey: string | null;
    setSession: (session: SessionInfo | null) => void;
    /** Logout: erases the session on the backend (password is wiped from memory). */
    logout: () => Promise<void>;
    /** Commands returned NOT_AUTHENTICATED - force a return to login. */
    requireReauth: () => void;
}

const SessionContext = createContext<SessionContextType | undefined>(undefined);

export function SessionProvider({ children }: { children: ReactNode }) {
    const [session, setSessionState] = useState<SessionInfo | null>(null);
    const [checking, setChecking] = useState(true);
    const { config, isLoaded } = useConfig();
    const connectionKey = JSON.stringify([
        config.ldapUrl,
        config.baseDn,
        // Effective TLS transport is determined by the normalized LDAP scheme.
        config.allowInvalidTls,
        config.testMode,
    ]);
    const previousConnection = useRef<{ key: string; testMode: boolean } | null>(null);

    useEffect(() => {
        let cancelled = false;
        tauriInvoke<SessionInfo | null>('session_status')
            .then((value) => {
                if (!cancelled) setSessionState(value);
            })
            .catch(() => {
                if (!cancelled) setSessionState(null);
            })
            .finally(() => {
                if (!cancelled) setChecking(false);
            });
        return () => {
            cancelled = true;
        };
    }, []);

    useEffect(() => {
        if (!isLoaded || !session) {
            previousConnection.current = null;
            return;
        }
        const previous = previousConnection.current;
        previousConnection.current = { key: connectionKey, testMode: config.testMode };
        if (!previous || previous.key === connectionKey) return;
        // Test-mode transitions have their own logout animation.
        if (config.testMode || previous.testMode !== config.testMode) return;
        let active = true;
        const clear = () => {
            if (active) setSessionState((current) => (current === session ? null : current));
        };
        tauriInvoke<SessionInfo | null>('session_status')
            .then((value) => {
                if (!value) clear();
            })
            .catch(clear);
        return () => {
            active = false;
        };
    }, [connectionKey, config.testMode, isLoaded, session]);

    const setSession = useCallback((value: SessionInfo | null) => {
        setSessionState(value);
    }, []);

    const logout = useCallback(async () => {
        try {
            await tauriInvoke('logout');
        } finally {
            setSessionState(null);
        }
    }, []);

    const requireReauth = useCallback(() => {
        setSessionState(null);
    }, []);

    return (
        <SessionContext.Provider
            value={{
                session,
                checking,
                connectionKey: isLoaded ? connectionKey : null,
                setSession,
                logout,
                requireReauth,
            }}
        >
            {children}
        </SessionContext.Provider>
    );
}

export function useSession() {
    const context = useContext(SessionContext);
    if (context === undefined) {
        throw new Error('useSession must be used within a SessionProvider');
    }
    return context;
}

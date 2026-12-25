import { createContext, useCallback, useContext, useEffect, useState, ReactNode } from 'react';
import type { SessionInfo } from '../types';
import { tauriInvoke } from '../lib/ipc';

interface SessionContextType {
    session: SessionInfo | null;
    /** true until the session status is fetched at startup. */
    checking: boolean;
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
        <SessionContext.Provider value={{ session, checking, setSession, logout, requireReauth }}>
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

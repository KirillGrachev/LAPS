import { useCallback, useEffect, useRef, useState } from 'react';
import type { AuditEvent, AuditPage } from '../types';
import { tauriInvoke, toIpcError } from '../lib/ipc';
import { system } from '../lib/system';

export const AUDIT_PAGE_SIZE = 10;

export function useAuditLogs() {
    const [logs, setLogs] = useState<AuditEvent[]>([]);
    const [total, setTotal] = useState(0);
    const [page, setPage] = useState(0);
    const [isLoading, setIsLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [incomplete, setIncomplete] = useState(false);
    const requestId = useRef(0);
    const inFlight = useRef<{ page: number; promise: Promise<void> } | null>(null);

    const fetchPage = useCallback((pageIndex: number) => {
        if (inFlight.current?.page === pageIndex) return inFlight.current.promise;

        const currentRequest = ++requestId.current;
        setIsLoading(true);
        setError(null);
        setIncomplete(false);
        // Defer invocation until the in-flight reference has been installed.
        const promise = Promise.resolve().then(async () => {
            try {
                const result = await tauriInvoke<AuditPage>('list_audit', {
                    limit: AUDIT_PAGE_SIZE,
                    offset: pageIndex * AUDIT_PAGE_SIZE,
                });
                if (currentRequest !== requestId.current) return;
                setTotal(result.total);
                setLogs(result.entries);
                setIncomplete(result.incomplete === true);

                // If the page went empty after an update, fall back to the first page.
                if (result.entries.length === 0 && pageIndex > 0) setPage(0);
            } catch (err) {
                if (currentRequest !== requestId.current) return;
                // Old records must not be presented under a failed page's number.
                setLogs([]);
                setError(toIpcError(err).message);
            } finally {
                if (currentRequest === requestId.current) {
                    inFlight.current = null;
                    setIsLoading(false);
                }
            }
        });
        inFlight.current = { page: pageIndex, promise };
        return promise;
    }, []);

    useEffect(() => {
        void fetchPage(page);
    }, [fetchPage, page]);

    const refresh = useCallback(() => fetchPage(page), [fetchPage, page]);

    const openFolder = useCallback(async () => {
        try {
            await system.openAuditFolder();
        } catch (err) {
            setError(toIpcError(err).message);
        }
    }, []);

    const totalPages = Math.max(1, Math.ceil(total / AUDIT_PAGE_SIZE));

    return {
        logs,
        total,
        page,
        totalPages,
        isLoading,
        error,
        incomplete,
        refresh,
        setPage,
        openFolder,
    };
}

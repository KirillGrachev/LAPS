/**
 * Журнал аудита: постраничная загрузка с бэкенда (`list_audit`).
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { AuditEvent, AuditPage } from '../types';
import { tauriInvoke, toIpcError } from '../lib/ipc';
import { system } from '../lib/system';

export const AUDIT_PAGE_SIZE = 10;

export function useAuditLogs() {
    const [logs, setLogs] = useState<AuditEvent[]>([]);
    const [total, setTotal] = useState(0);
    const [page, setPage] = useState(0);
    const [isLoading, setIsLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const requestId = useRef(0);

    const fetchPage = useCallback(async (pageIndex: number) => {
        const currentRequest = ++requestId.current;
        setIsLoading(true);
        setError(null);
        try {
            const result = await tauriInvoke<AuditPage>('list_audit', {
                limit: AUDIT_PAGE_SIZE,
                offset: pageIndex * AUDIT_PAGE_SIZE,
            });
            if (currentRequest !== requestId.current) return;
            setTotal(result.total);

            // Если после обновления журнала страница опустела, возвращаемся на первую.
            if (result.entries.length === 0 && pageIndex > 0) {
                setPage(0);
                return;
            }
            setLogs(result.entries);
        } catch (err) {
            if (currentRequest === requestId.current) setError(toIpcError(err).message);
        } finally {
            if (currentRequest === requestId.current) setIsLoading(false);
        }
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
        refresh,
        setPage,
        openFolder,
    };
}

/**
 * Search tab logic: LAPS password lookup, expiry reset/renewal, and
 * copy with clipboard auto-clear.
 *
 * Native clipboard leases expire independently of this component.
 */
import { useCallback } from 'react';
import { toast } from 'sonner';
import type { LapsInfo } from '../types';
import { tauriInvoke, toIpcError } from '../lib/ipc';
import { clearClipboardIfCurrent, clearLastClipboard, writeClipboardText } from '../lib/clipboard';
import { useTranslation } from '../i18n/index.tsx';
import { useConfig } from '../context/ConfigContext';
import { useSearchContext } from '../context/SearchContext';
import { useSession } from '../context/SessionContext';
import { useErrorHandler } from './useErrorHandler';
import { validateComputerQuery, validateLocalDateTime } from '../services/validationService';

export function useLapsSearch() {
    const {
        isSearching,
        isRotating,
        rotationKind,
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
    } = useSearchContext();

    const { config } = useConfig();
    const { requireReauth } = useSession();
    const { t } = useTranslation();
    const { getMessage } = useErrorHandler();

    /** Session may have expired (logout in another window): force re-login. */
    const handleFailure = useCallback(
        (err: unknown): string => {
            if (toIpcError(err).code === 'NOT_AUTHENTICATED') {
                requireReauth();
            }
            return getMessage(err);
        },
        [getMessage, requireReauth],
    );

    const discardResult = useCallback(() => {
        setResult(null);
        if (config.clipboardClearSeconds > 0) {
            void clearLastClipboard().catch(() => {
                // Backend retries a failed clear of its own lease.
            });
        }
    }, [config.clipboardClearSeconds, setResult]);

    const handleSearch = useCallback(
        async (rawQuery: string) => {
            // The provider owns the lock synchronously, even across a tab remount.
            if (isOperationActive()) return;
            const query = rawQuery.trim();
            setLastSearchQuery(query);
            const validation = validateComputerQuery(query);
            if (!validation.valid) {
                invalidateRequests();
                discardResult();
                const msg = t(validation.errorKey ?? 'search.errors.pattern');
                setError(msg);
                toast.error(msg, { id: 'search-validation' });
                return;
            }

            const token = beginOperation('search');
            if (token === null) return;
            // An earlier computer's password and rotation target must not stay
            // actionable while a different lookup is in flight.
            discardResult();
            setError(null);
            const epoch = getSessionEpoch();
            const current = () => isOperationCurrent(token) && epoch === getSessionEpoch();
            try {
                const info = await tauriInvoke<LapsInfo>('search_computer', { query });
                if (!current()) return;
                setResult(info);
            } catch (err) {
                if (!current()) return;
                setResult(null);
                const friendly = handleFailure(err);
                setError(friendly);
                toast.error(friendly, { id: 'search-error', duration: 8000 });
                console.error('search_computer failed:', toIpcError(err));
            } finally {
                finishOperation(token);
            }
        },
        [
            beginOperation,
            discardResult,
            finishOperation,
            getSessionEpoch,
            handleFailure,
            invalidateRequests,
            isOperationActive,
            isOperationCurrent,
            setError,
            setLastSearchQuery,
            setResult,
            t,
        ],
    );

    /** Reset expiry ("change password now") or rotate to a specific date. */
    const handleRotate = useCallback(
        async (mode: 'now' | 'at', localDateTime?: string) => {
            if (!result || result !== getCurrentResult() || isOperationActive()) return;
            if (mode === 'at' && !validateLocalDateTime(localDateTime ?? '').valid) {
                toast.error(t('search.errors.invalidDate'), { id: 'rotation-validation' });
                return;
            }

            const token = beginOperation(mode);
            if (token === null) return;
            setError(null);
            const epoch = getSessionEpoch();
            const current = () => isOperationCurrent(token) && epoch === getSessionEpoch();
            try {
                const updated = await tauriInvoke<LapsInfo>('rotate_password', {
                    dn: result.dn,
                    mode,
                    localDateTime: localDateTime ?? null,
                });
                if (!current()) return;
                setResult(updated);
                toast.success(mode === 'now' ? t('search.rotation.successNow') : t('search.rotation.successAt'), {
                    id: 'rotation-result',
                    duration: 6000,
                });
            } catch (err) {
                if (!current()) return;
                const friendly = handleFailure(err);
                setError(friendly);
                toast.error(friendly, { id: 'rotation-error', duration: 8000 });
            } finally {
                finishOperation(token);
            }
        },
        [
            beginOperation,
            finishOperation,
            getCurrentResult,
            getSessionEpoch,
            handleFailure,
            isOperationActive,
            isOperationCurrent,
            result,
            setError,
            setResult,
            t,
        ],
    );

    /**
     * Copy password and record the audit event. The native expiry starts
     * when the clipboard is written, not after the audit response.
     */
    const copyPassword = useCallback(async (): Promise<boolean> => {
        if (!result?.password || result !== getCurrentResult() || isOperationActive()) return false;
        const epoch = getSessionEpoch();
        const generation = getRequestGeneration();
        const current = () =>
            epoch === getSessionEpoch() && generation === getRequestGeneration() && result === getCurrentResult();
        let receipt;
        try {
            receipt = await writeClipboardText(result.password);
        } catch {
            if (current()) toast.error(t('errors.INTERNAL'), { id: 'copy-error' });
            return false;
        }
        if (!current()) {
            void clearClipboardIfCurrent(receipt.ticket).catch(() => {});
            return false;
        }

        toast.success(t('search.copiedToast'), { id: 'copy-success' });
        if (receipt.clearSeconds > 0) {
            toast.info(t('search.clipboardClearToast', { seconds: receipt.clearSeconds }), { id: 'copy-clear-info' });
        }
        try {
            await tauriInvoke('note_password_copied', { computerName: result.computerName });
        } catch {
            if (current()) toast.warning(t('search.copyAuditError'), { id: 'copy-audit-error' });
        }
        return current();
    }, [getCurrentResult, getRequestGeneration, getSessionEpoch, isOperationActive, result, t]);

    const clearResult = useCallback(() => {
        invalidateRequests();
        discardResult();
        setError(null);
        setLastSearchQuery('');
        toast.dismiss('search-validation');
        toast.dismiss('search-error');
    }, [discardResult, invalidateRequests, setError, setLastSearchQuery]);

    return {
        isSearching,
        isRotating,
        rotationKind,
        result,
        error,
        lastSearchQuery,
        setLastSearchQuery,
        handleSearch,
        handleRotate,
        copyPassword,
        clearResult,
    };
}

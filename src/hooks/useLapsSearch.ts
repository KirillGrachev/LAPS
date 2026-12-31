/**
 * Search tab logic: LAPS password lookup, expiry reset/renewal, and
 * copy with clipboard auto-clear.
 *
 * Native clipboard leases expire independently of this component.
 */
import { useCallback, useRef } from 'react';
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

    /**
     * Request generation counter: clear, new search, or rotation invalidates
     * the previous request so a late response cannot resurface a stale
     * password card.
     */
    const requestSeq = useRef(0);

    const handleSearch = useCallback(
        async (rawQuery: string) => {
            const query = rawQuery.trim();
            setLastSearchQuery(query);

            const validation = validateComputerQuery(query);
            if (!validation.valid) {
                const msg = t(validation.errorKey ?? 'search.errors.pattern');
                setError(msg);
                toast.error(msg, { id: 'search-validation' });
                return;
            }

            setIsSearching(true);
            setError(null);
            const seq = ++requestSeq.current;
            const epoch = getSessionEpoch();
            try {
                const info = await tauriInvoke<LapsInfo>('search_computer', { query });
                if (seq !== requestSeq.current || epoch !== getSessionEpoch()) return;
                setResult(info);
            } catch (err) {
                if (seq !== requestSeq.current || epoch !== getSessionEpoch()) return;
                setResult(null);
                const friendly = handleFailure(err);
                setError(friendly);
                toast.error(friendly, { id: 'search-error', duration: 8000 });
                console.error('search_computer failed:', toIpcError(err));
            } finally {
                if (seq === requestSeq.current && epoch === getSessionEpoch()) setIsSearching(false);
            }
        },
        [handleFailure, getSessionEpoch, setError, setIsSearching, setLastSearchQuery, setResult, t],
    );

    /** Reset expiry ("change password now") or rotate to a specific date. */
    const handleRotate = useCallback(
        async (mode: 'now' | 'at', localDateTime?: string) => {
            if (!result) return;
            if (mode === 'at' && !validateLocalDateTime(localDateTime ?? '').valid) {
                toast.error(t('search.errors.invalidDate'), { id: 'rotation-validation' });
                return;
            }

            setIsRotating(true);
            setRotationKind(mode);
            setError(null);
            const seq = ++requestSeq.current;
            const epoch = getSessionEpoch();
            try {
                const updated = await tauriInvoke<LapsInfo>('rotate_password', {
                    dn: result.dn,
                    mode,
                    localDateTime: localDateTime ?? null,
                });
                if (seq !== requestSeq.current || epoch !== getSessionEpoch()) return;
                setResult(updated);
                toast.success(mode === 'now' ? t('search.rotation.successNow') : t('search.rotation.successAt'), {
                    id: 'rotation-result',
                    duration: 6000,
                });
            } catch (err) {
                if (seq !== requestSeq.current || epoch !== getSessionEpoch()) return;
                const friendly = handleFailure(err);
                setError(friendly);
                toast.error(friendly, { id: 'rotation-error', duration: 8000 });
            } finally {
                if (seq === requestSeq.current && epoch === getSessionEpoch()) {
                    setIsRotating(false);
                    setRotationKind(null);
                }
            }
        },
        [handleFailure, result, getSessionEpoch, setError, setIsRotating, setRotationKind, setResult, t],
    );

    /**
     * Copy password and record the audit event. The native expiry starts
     * when the clipboard is written, not after the audit response.
     */
    const copyPassword = useCallback(async (): Promise<boolean> => {
        if (!result?.password) return false;
        const epoch = getSessionEpoch();
        const seq = requestSeq.current;
        let receipt;
        try {
            receipt = await writeClipboardText(result.password);
        } catch {
            toast.error(t('errors.INTERNAL'), { id: 'copy-error' });
            return false;
        }
        if (epoch !== getSessionEpoch() || seq !== requestSeq.current) {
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
            toast.warning(t('search.copyAuditError'), { id: 'copy-audit-error' });
        }
        return true;
    }, [getSessionEpoch, result, t]);

    const clearResult = useCallback(() => {
        requestSeq.current += 1;
        setIsSearching(false);
        setIsRotating(false);
        setRotationKind(null);
        if (config.clipboardClearSeconds > 0) {
            void clearLastClipboard().catch(() => {
                // Backend retries a failed clear.
            });
        }
        setResult(null);
        setError(null);
        setLastSearchQuery('');
        toast.dismiss('search-validation');
        toast.dismiss('search-error');
    }, [
        config.clipboardClearSeconds,
        setError,
        setIsRotating,
        setIsSearching,
        setLastSearchQuery,
        setResult,
        setRotationKind,
    ]);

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

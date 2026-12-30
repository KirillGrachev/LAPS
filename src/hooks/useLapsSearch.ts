/**
 * Search tab logic: LAPS password lookup, expiry reset/renewal, and
 * copy with clipboard auto-clear.
 *
 * The clipboard auto-clear timers live in a ref and are cancelled on a new
 * copy, result clear, and unmount.
 */
import { useCallback, useEffect, useRef } from 'react';
import { toast } from 'sonner';
import type { LapsInfo } from '../types';
import { tauriInvoke, toIpcError } from '../lib/ipc';
import { clearClipboardIfEquals, writeClipboardText } from '../lib/clipboard';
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

    const clipboardTimers = useRef<number[]>([]);
    /**
     * Request generation counter: clear, new search, or rotation invalidates
     * the previous request so a late response cannot resurface a stale
     * password card.
     */
    const requestSeq = useRef(0);

    const clearClipboardTimers = useCallback(() => {
        clipboardTimers.current.forEach((id) => window.clearTimeout(id));
        clipboardTimers.current = [];
    }, []);

    useEffect(() => clearClipboardTimers, [clearClipboardTimers]);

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
     * Copy password, schedule clipboard auto-clear, record audit event.
     *
     * The audit event is awaited before the success toast because silently
     * dropping it leaves an incomplete journal. Clearing compares clipboard
     * contents inside Rust, so the password value is never exposed.
     */
    const copyPassword = useCallback(async (): Promise<boolean> => {
        if (!result?.password) return false;
        const password = result.password;

        try {
            await writeClipboardText(password);
        } catch {
            toast.error(t('errors.INTERNAL'), { id: 'copy-error' });
            return false;
        }

        toast.success(t('search.copiedToast'), { id: 'copy-success' });

        try {
            await tauriInvoke('note_password_copied', { computerName: result.computerName });
        } catch (err) {
            console.warn('audit copy event failed:', err);
            toast.warning(t('search.copyAuditError'), { id: 'copy-audit-error' });
        }

        clearClipboardTimers();
        const seconds = config.clipboardClearSeconds;
        if (seconds > 0) {
            toast.info(t('search.clipboardClearToast', { seconds }), { id: 'copy-clear-info' });
            const timer = window.setTimeout(async () => {
                try {
                    if (await clearClipboardIfEquals(password)) {
                        toast.info(t('search.clipboardClearedToast'), { id: 'copy-cleared' });
                    }
                } catch {
                    toast.warning(t('search.clipboardClearFailed'), {
                        id: 'copy-clear-failed',
                    });
                }
            }, seconds * 1000);
            clipboardTimers.current.push(timer);
        }
        return true;
    }, [clearClipboardTimers, config.clipboardClearSeconds, result, t]);

    const clearResult = useCallback(() => {
        requestSeq.current += 1;
        clearClipboardTimers();
        setIsSearching(false);
        setIsRotating(false);
        setRotationKind(null);
        const password = result?.password;
        if (password && config.clipboardClearSeconds > 0) {
            void (async () => {
                try {
                    await clearClipboardIfEquals(password);
                } catch {
                    // Clipboard may be unavailable; best effort only.
                }
            })();
        }
        setResult(null);
        setError(null);
        setLastSearchQuery('');
        toast.dismiss('search-validation');
        toast.dismiss('search-error');
    }, [
        clearClipboardTimers,
        config.clipboardClearSeconds,
        result?.password,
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

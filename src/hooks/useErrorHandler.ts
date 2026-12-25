import { useTranslation } from '../i18n/index.tsx';
import { toIpcError } from '../lib/ipc';

/**
 * Human-readable backend error message.
 *
 * The backend returns `{ code, message }`, where `message` is detailed Russian
 * text (RU-first product) with context (names, addresses, AD codes). In the
 * Russian locale it is shown as is — richer than a generic code translation.
 * In other locales the `errors.<CODE>` translation is used, with `message`
 * as the fallback for unknown codes.
 */
export function useErrorHandler() {
    const { t, language } = useTranslation();

    const getMessage = (error: unknown): string => {
        const ipcError = toIpcError(error);
        if (language !== 'ru') {
            const key = `errors.${ipcError.code}`;
            const translated = t(key);
            if (translated !== key) {
                // details arrive from the backend in Russian; do not append them in the EN locale.
                return translated;
            }
        }
        return ipcError.message || t('errors.UNKNOWN');
    };

    return { getMessage };
}

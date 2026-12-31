import { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { Eye, EyeOff, CheckCircle2, Copy } from '../ui/icons';
import { Input } from '../ui/Input';
import { Button } from '../ui/Button';
import type { LapsInfo } from '../../types';
import { useTranslation } from '../../i18n/index.tsx';
import { formatDateTime } from '../../lib/format';
import { ExpirationStatusLine } from './ExpirationStatusLine';

export interface PasswordResultProps {
    result: LapsInfo | null;
    busy?: boolean;
    /** true - the password actually reached the clipboard. */
    copyPassword: () => Promise<boolean>;
}

/** How long the revealed password stays visible before being masked again. */
const AUTO_HIDE_MS = 30_000;

/** Fixed mask length: the dot count must not reveal the password length. */
const MASK_LENGTH = 16;

/**
 * Result card: computer, password (mask/show/copy),
 * one metadata line and diagnostics for encrypted storage.
 */
export function PasswordResult({ result, copyPassword, busy = false }: PasswordResultProps) {
    const { t, language } = useTranslation();
    const [isVisible, setIsVisible] = useState(false);
    const [copied, setCopied] = useState(false);
    const [copying, setCopying] = useState(false);

    // A new card (different computer or a new password after rotation) is
    // masked again: the secret must not stay visible just because "show" was
    // pressed for the previous password. The key is the DN + password pair.
    useEffect(() => {
        setIsVisible(false);
        setCopied(false);
        setCopying(false);
    }, [result?.dn, result?.password, busy]);

    // The revealed password re-masks itself after 30 seconds.
    useEffect(() => {
        if (!isVisible) return;
        const timer = window.setTimeout(() => setIsVisible(false), AUTO_HIDE_MS);
        return () => window.clearTimeout(timer);
    }, [isVisible]);

    useEffect(() => {
        if (!copied) return;
        const timer = window.setTimeout(() => setCopied(false), 2000);
        return () => window.clearTimeout(timer);
    }, [copied]);

    if (!result) return null;

    const handleCopy = async () => {
        // Don't show "Ready" if clipboard.writeText failed.
        if (busy || copying) return;
        setCopying(true);
        try {
            setCopied(await copyPassword());
        } finally {
            setCopying(false);
        }
    };

    return (
        <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ duration: 0.18, ease: 'easeOut' }}
            className="w-full bg-surface rounded-2xl p-5 sm:p-6 flex flex-col gap-5"
        >
            <div className="flex flex-col gap-1 min-w-0">
                <span className="text-ui-xl font-black text-foreground tracking-tight uppercase truncate">
                    {result.computerName}
                </span>
            </div>

            {result.flavor === 'windowsEncrypted' && result.password === null && (
                <div className="flex flex-col gap-1 text-ui-sm font-medium text-muted-foreground leading-relaxed">
                    <span>{t('search.encrypted.notDecryptedHint')}</span>
                    {result.decryptError && (
                        <details className="font-mono text-ui-xs text-muted-foreground/60">
                            <summary className="cursor-pointer select-none font-sans text-ui-xs font-bold text-muted-foreground">
                                {t('search.encrypted.decryptErrorLabel')}
                            </summary>
                            <div className="mt-1 max-h-24 overflow-auto break-all pr-1">
                                {result.decryptError.length > 600
                                    ? `${result.decryptError.slice(0, 600)}…`
                                    : result.decryptError}
                            </div>
                        </details>
                    )}
                </div>
            )}

            {(result.password !== null || result.flavor === 'windowsEncrypted') && (
                <div className="flex flex-col sm:flex-row gap-[8px] sm:gap-[10px]">
                    <div className="relative flex-1">
                        <Input
                            id="currentPassword"
                            type="text"
                            aria-label={t('search.passwordLabel')}
                            className={`w-full h-[48px] sm:h-[52px] text-ui-lg font-mono font-bold tracking-wide text-center ${
                                result.password === null
                                    ? 'pr-4 text-muted-foreground/70 font-sans text-ui-base select-none'
                                    : 'pr-12'
                            }`}
                            value={
                                result.password === null
                                    ? t('search.encrypted.notDecrypted')
                                    : isVisible && !busy
                                      ? result.password
                                      : '•'.repeat(MASK_LENGTH)
                            }
                            readOnly
                            tabIndex={0}
                        />
                        {result.password !== null && (
                            <button
                                type="button"
                                disabled={busy}
                                onClick={() => setIsVisible(!isVisible)}
                                aria-label={isVisible ? t('app.hide') : t('app.show')}
                                aria-pressed={isVisible}
                                className="absolute right-3 top-1/2 -translate-y-1/2 p-2 text-muted-foreground hover:text-foreground transition-colors"
                                title={isVisible ? t('app.hide') : t('app.show')}
                            >
                                {isVisible ? (
                                    <EyeOff size={26} strokeWidth={2.2} />
                                ) : (
                                    <Eye size={26} strokeWidth={2.2} />
                                )}
                            </button>
                        )}
                    </div>
                    <Button
                        variant={copied ? 'primary' : 'outline'}
                        type="button"
                        onClick={() => void handleCopy()}
                        disabled={!result.password || busy || copying}
                        aria-label={copied ? t('app.ready') : t('search.copyBtn')}
                        aria-busy={copying}
                        className={`relative font-bold h-[48px] sm:h-[52px] px-6 transition-colors w-full sm:w-[180px] sm:min-w-[180px] flex-shrink-0 ${
                            copied ? 'bg-green-600 hover:bg-green-700 border-transparent text-white' : ''
                        }`}
                    >
                        <AnimatePresence mode="wait" initial={false}>
                            {copied ? (
                                <motion.div
                                    key="copied"
                                    initial={{ opacity: 0 }}
                                    animate={{ opacity: 1 }}
                                    exit={{ opacity: 0 }}
                                    transition={{ duration: 0.16 }}
                                    className="flex items-center gap-2 justify-center"
                                >
                                    <CheckCircle2 size={24} strokeWidth={3} />
                                    <span className="whitespace-nowrap">{t('app.ready')}</span>
                                </motion.div>
                            ) : (
                                <motion.div
                                    key="copy"
                                    initial={{ opacity: 0 }}
                                    animate={{ opacity: 1 }}
                                    exit={{ opacity: 0 }}
                                    transition={{ duration: 0.16 }}
                                    className="flex items-center gap-2 justify-center"
                                >
                                    <Copy size={24} />
                                    <span className="whitespace-nowrap">{t('search.copyBtn')}</span>
                                </motion.div>
                            )}
                        </AnimatePresence>
                    </Button>
                </div>
            )}

            <div className="flex items-center gap-3 sm:gap-4 flex-wrap text-ui-sm text-muted-foreground font-medium">
                {result.updatedAt && (
                    <span>
                        {t('search.labels.updated')}: {formatDateTime(result.updatedAt, language)}
                    </span>
                )}
                {result.updatedAt && <span className="hidden sm:block w-px h-5 bg-border" aria-hidden="true" />}
                <ExpirationStatusLine result={result} />
            </div>
        </motion.div>
    );
}

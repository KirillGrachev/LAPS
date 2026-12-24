import { ReactNode, useEffect, useId, useRef } from 'react';
import { X, AlertTriangle } from './icons';
import { motion, AnimatePresence } from 'motion/react';
import { Button } from './Button';

interface ConfirmDialogProps {
    open: boolean;
    title: string;
    message: ReactNode;
    confirmLabel: string;
    cancelLabel: string;
    onConfirm: () => void;
    onCancel: () => void;
    /** Опасное действие - красная кнопка подтверждения. */
    danger?: boolean;
    busy?: boolean;
}

/**
 * Лёгкий диалог подтверждения: мягкое появление/закрытие, без резкой
 * подмены содержимого.
 */
export function ConfirmDialog({
    open,
    title,
    message,
    confirmLabel,
    cancelLabel,
    onConfirm,
    onCancel,
    danger = false,
    busy = false,
}: ConfirmDialogProps) {
    const dialogRef = useRef<HTMLDivElement>(null);
    const titleId = useId();
    const descriptionId = useId();
    const busyRef = useRef(busy);
    const onCancelRef = useRef(onCancel);

    // busy и onCancel меняются независимо от open; держим свежие значения в
    // refs, чтобы не перезапускать эффект фокуса и не сбрасывать позицию.
    useEffect(() => {
        busyRef.current = busy;
        onCancelRef.current = onCancel;
    }, [busy, onCancel]);

    useEffect(() => {
        if (!open) return;
        const previous = document.activeElement as HTMLElement | null;
        const dialog = dialogRef.current;
        const focusables = () =>
            Array.from(
                dialog?.querySelectorAll<HTMLElement>(
                    'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
                ) ?? [],
            );
        focusables()[0]?.focus();
        const onKeyDown = (event: KeyboardEvent) => {
            if (event.key === 'Escape' && !busyRef.current) {
                event.preventDefault();
                onCancelRef.current();
            } else if (event.key === 'Tab') {
                const items = focusables();
                if (items.length === 0) return;
                const first = items[0];
                const last = items[items.length - 1];
                if (event.shiftKey && document.activeElement === first) {
                    event.preventDefault();
                    last.focus();
                } else if (!event.shiftKey && document.activeElement === last) {
                    event.preventDefault();
                    first.focus();
                }
            }
        };
        document.addEventListener('keydown', onKeyDown);
        return () => {
            document.removeEventListener('keydown', onKeyDown);
            previous?.focus();
        };
    }, [open]);

    return (
        <AnimatePresence>
            {open && (
                <motion.div
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    exit={{ opacity: 0 }}
                    transition={{ duration: 0.16 }}
                    className="fixed inset-0 z-[150] flex items-center justify-center bg-black/60 backdrop-blur-sm p-[20px]"
                    onClick={busy ? undefined : onCancel}
                >
                    <motion.div
                        ref={dialogRef}
                        role="dialog"
                        aria-modal="true"
                        aria-labelledby={titleId}
                        aria-describedby={descriptionId}
                        tabIndex={-1}
                        initial={{ opacity: 0, scale: 0.96, y: 8 }}
                        animate={{ opacity: 1, scale: 1, y: 0 }}
                        exit={{ opacity: 0, scale: 0.97, y: 6 }}
                        transition={{ duration: 0.18, ease: 'easeOut' }}
                        className="bg-surface w-full max-w-md rounded-2xl p-7 shadow-2xl flex flex-col gap-5"
                        onClick={(e) => e.stopPropagation()}
                    >
                        <div className="flex items-start justify-between gap-4">
                            <div className="flex items-center gap-3 min-w-0">
                                {danger && (
                                    <div className="w-9 h-9 rounded-lg bg-red-500/10 border border-red-500/20 flex items-center justify-center shrink-0">
                                        <AlertTriangle size={16} className="text-red-500" />
                                    </div>
                                )}
                                <h3 id={titleId} className="text-ui-lg font-bold text-foreground tracking-tight">
                                    {title}
                                </h3>
                            </div>
                            <button
                                type="button"
                                onClick={onCancel}
                                disabled={busy}
                                className="p-1.5 rounded-lg hover:bg-surface-hover text-muted-foreground transition-colors disabled:opacity-40 shrink-0"
                                aria-label={cancelLabel}
                            >
                                <X size={16} />
                            </button>
                        </div>

                        <div
                            id={descriptionId}
                            className="text-ui-base leading-relaxed text-muted-foreground font-medium"
                        >
                            {message}
                        </div>

                        <div className="flex justify-end gap-3 mt-1">
                            <Button
                                variant="outline"
                                onClick={onCancel}
                                disabled={busy}
                                className="px-5 py-2 text-ui-base"
                            >
                                {cancelLabel}
                            </Button>
                            <Button
                                variant={danger ? 'danger' : 'primary'}
                                onClick={onConfirm}
                                disabled={busy}
                                className={`px-5 py-2 text-ui-base ${
                                    danger
                                        ? 'bg-red-600 hover:bg-red-700 border-transparent text-white enabled:hover:bg-red-700'
                                        : ''
                                }`}
                            >
                                {confirmLabel}
                            </Button>
                        </div>
                    </motion.div>
                </motion.div>
            )}
        </AnimatePresence>
    );
}

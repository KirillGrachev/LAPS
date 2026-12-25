import { useState } from 'react';
import { RefreshCcw, Loader2, Info } from '../ui/icons';
import { Button } from '../ui/Button';
import { DateTimePicker } from '../ui/DateTimePicker';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import type { LapsInfo } from '../../types';
import { useTranslation } from '../../i18n/index.tsx';

export interface ExpirationFormProps {
    result: LapsInfo | null;
    isRotating: boolean;
    rotationKind: 'now' | 'at' | null;
    onRotate: (mode: 'now' | 'at', localDateTime?: string) => void;
}

/** Default value: +7 days, 12:00 (local string YYYY-MM-DDTHH:mm). */
function defaultDateTime(): string {
    const d = new Date();
    d.setDate(d.getDate() + 7);
    d.setHours(12, 0, 0, 0);
    const pad = (n: number) => n.toString().padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/**
 * Controls the LAPS password expiration:
 * * "Rotate now" - resets the expiration (the agent generates a new password
 *   on the next policy application), with a confirmation dialog;
 * * "Change expiration" - writes a specific date (extension).
 */
export function ExpirationForm({ result, isRotating, rotationKind, onRotate }: ExpirationFormProps) {
    const { t } = useTranslation();
    const [confirmOpen, setConfirmOpen] = useState(false);
    const [dateTime, setDateTime] = useState(defaultDateTime);

    if (!result) return null;

    const disabled = isRotating || !result.rotationPossible;

    return (
        <div className="w-full bg-surface rounded-2xl p-5 flex flex-col gap-4">
            <div className="flex flex-col sm:flex-row gap-3">
                <Button
                    type="button"
                    variant="outline"
                    disabled={disabled}
                    onClick={() => setConfirmOpen(true)}
                    className="h-[46px] px-5 font-bold flex-1 gap-2.5"
                    title={t('search.rotation.resetHint')}
                >
                    {rotationKind === 'now' ? <Loader2 size={16} className="animate-spin" /> : <RefreshCcw size={16} />}
                    {t('search.rotation.resetNowBtn')}
                </Button>

                <DateTimePicker
                    value={dateTime}
                    onChange={setDateTime}
                    disabled={disabled}
                    ariaLabel={t('search.rotation.newExpirationLabel')}
                    className="flex-1 min-w-0"
                    onApply={(next) => onRotate('at', next)}
                    applying={rotationKind === 'at'}
                />
            </div>

            {!result.rotationPossible && (
                <div className="flex items-start gap-2 text-ui-sm text-muted-foreground font-medium">
                    <Info size={13} className="mt-0.5 shrink-0 opacity-60" />
                    {t('search.rotation.notPossible')}
                </div>
            )}

            <ConfirmDialog
                open={confirmOpen}
                danger
                busy={isRotating && rotationKind === 'now'}
                title={t('search.rotation.resetNowConfirmTitle')}
                message={t('search.rotation.resetNowConfirmMsg', { computer: result.computerName })}
                confirmLabel={t('search.rotation.resetNowConfirmBtn')}
                cancelLabel={t('common.cancel')}
                onConfirm={() => {
                    onRotate('now');
                    setConfirmOpen(false);
                }}
                onCancel={() => setConfirmOpen(false)}
            />
        </div>
    );
}

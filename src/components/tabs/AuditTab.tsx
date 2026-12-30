import { useEffect, useLayoutEffect, useRef } from 'react';
import { RefreshCw, FolderOpen, CheckCircle2, XCircle, ScrollText } from '../ui/icons';
import { PageLayout } from '../ui/PageLayout';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../ui/Table';
import { useTranslation } from '../../i18n/index.tsx';
import { isTestModeActive } from '../../lib/ipc';
import { AUDIT_PAGE_SIZE, useAuditLogs } from '../../hooks/useAuditLogs';
import { formatLogTime } from '../../lib/format';
import type { AuditAction } from '../../types';

/** Color by action and result: error - red, copy - amber, rotate - blue, success - neutral/emerald. */
function actionClasses(action: AuditAction, code: string): string {
    if (code !== 'OK') return 'text-red-500';
    switch (action) {
        case 'copy':
            return 'text-amber-500';
        case 'rotate':
            return 'text-blue-500';
        case 'login':
        case 'logout':
        case 'config_saved':
        case 'connection_test':
            return 'text-muted-foreground';
        default:
            return 'text-emerald-600 dark:text-emerald-400';
    }
}

const SPIN_SPEED = 360;
const SPIN_RAMP_MS = 250;
const SPIN_STOP_MS = 350;

/** Skeleton rows: same row count and row height as data rows to avoid layout jumps. */
function SkeletonRows({ count }: { count: number }) {
    return (
        <>
            {Array.from({ length: count }, (_, index) => (
                <TableRow key={index} className="h-[58px]" aria-hidden="true">
                    <TableCell>
                        <span className="block h-3 w-24 animate-pulse rounded bg-muted-foreground/15" />
                    </TableCell>
                    <TableCell>
                        <span className="block h-3 w-32 animate-pulse rounded bg-muted-foreground/15" />
                    </TableCell>
                    <TableCell>
                        <span className="block h-3 w-20 animate-pulse rounded bg-muted-foreground/15" />
                    </TableCell>
                    <TableCell>
                        <span className="block h-3 w-28 animate-pulse rounded bg-muted-foreground/15" />
                    </TableCell>
                    <TableCell>
                        <span className="mx-auto block h-3 w-8 animate-pulse rounded bg-muted-foreground/15" />
                    </TableCell>
                </TableRow>
            ))}
        </>
    );
}

export function AuditTab() {
    const { t, language } = useTranslation();
    const { logs, total, page, totalPages, isLoading, error, incomplete, refresh, setPage, openFolder } =
        useAuditLogs();
    const scrollRef = useRef<HTMLDivElement>(null);
    const pendingScrollTop = useRef<number | null>(null);
    const wasLoading = useRef(false);

    const iconRef = useRef<HTMLSpanElement>(null);
    const phaseRef = useRef<'idle' | 'spinning' | 'stopping'>('idle');
    const angleRef = useRef(0);
    const rampStartRef = useRef(0);
    const stopStartRef = useRef(0);
    const stopFromRef = useRef(0);
    const stopToRef = useRef(0);

    /** Page changes should not reset the log scroll position. */
    const goToPage = (index: number) => {
        pendingScrollTop.current = scrollRef.current?.scrollTop ?? null;
        setPage(index);
    };

    useLayoutEffect(() => {
        if (isLoading) {
            wasLoading.current = true;
            return;
        }
        if (wasLoading.current && pendingScrollTop.current !== null && scrollRef.current) {
            scrollRef.current.scrollTop = pendingScrollTop.current;
            pendingScrollTop.current = null;
        }
        wasLoading.current = false;
    }, [isLoading, page]);

    // Driven by rAF instead of the built-in spin animation so the refresh icon
    // ramps up from rest and eases down to an upright angle instead of snapping.
    useEffect(() => {
        const el = iconRef.current;
        if (!el) return;

        if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
            el.style.transform = 'rotate(0deg)';
            return;
        }

        let raf = 0;
        let last: number | null = null;

        const frame = (now: number) => {
            const dt = last === null ? 0 : Math.min(now - last, 64);
            last = now;

            if (phaseRef.current === 'spinning') {
                const t = Math.min((now - rampStartRef.current) / SPIN_RAMP_MS, 1);
                angleRef.current += SPIN_SPEED * t * t * (dt / 1000);
                el.style.transform = `rotate(${angleRef.current}deg)`;
            } else {
                const t = Math.min((now - stopStartRef.current) / SPIN_STOP_MS, 1);
                const eased = 1 - (1 - t) ** 3;
                angleRef.current = stopFromRef.current + (stopToRef.current - stopFromRef.current) * eased;
                el.style.transform = `rotate(${angleRef.current}deg)`;
                if (t >= 1) {
                    phaseRef.current = 'idle';
                    return;
                }
            }

            raf = requestAnimationFrame(frame);
        };

        if (isLoading) {
            if (phaseRef.current !== 'spinning') {
                phaseRef.current = 'spinning';
                rampStartRef.current = performance.now();
            }
        } else if (phaseRef.current === 'spinning') {
            phaseRef.current = 'stopping';
            stopFromRef.current = angleRef.current;
            const upright = Math.ceil(angleRef.current / 360) * 360;
            stopToRef.current = upright > angleRef.current ? upright : upright + 360;
            stopStartRef.current = performance.now();
        } else {
            return;
        }

        raf = requestAnimationFrame(frame);

        return () => cancelAnimationFrame(raf);
    }, [isLoading]);

    const visiblePages =
        totalPages <= 7
            ? Array.from({ length: totalPages }, (_, index) => index)
            : Array.from(
                  new Set(
                      [0, page - 1, page, page + 1, totalPages - 1].filter((index) => index >= 0 && index < totalPages),
                  ),
              ).sort((a, b) => a - b);

    const flavorLabels: Record<string, string> = {
        legacy: t('audit.flavors.legacy'),
        windows_plain: t('audit.flavors.windows_plain'),
        windows_encrypted: t('audit.flavors.windows_encrypted'),
        none: t('audit.flavors.none'),
    };

    return (
        <PageLayout
            id="audit"
            title={t('audit.title')}
            subtitle={t('audit.subtitle')}
            rightElement={
                <div className="flex items-center gap-2 normal-case">
                    <button
                        type="button"
                        onClick={() => void refresh()}
                        className="inline-flex h-[34px] items-center gap-2 rounded-[12px] border border-border bg-surface px-3.5 text-[13px] font-semibold text-foreground transition-colors hover:bg-surface-hover"
                    >
                        <span ref={iconRef} className="inline-flex shrink-0">
                            <RefreshCw size={16} />
                        </span>
                        {t('audit.refreshBtn')}
                    </button>
                    <button
                        type="button"
                        onClick={() => void openFolder()}
                        className="inline-flex h-[34px] items-center gap-2 rounded-[12px] border border-border bg-surface px-3.5 text-[13px] font-semibold text-foreground transition-colors hover:bg-surface-hover"
                    >
                        <FolderOpen size={16} />
                        {t('audit.openFolderBtn')}
                    </button>
                </div>
            }
            contentClassName="overflow-hidden p-4 sm:p-6"
        >
            <div className="w-full h-full max-w-[90rem] mx-auto flex flex-col gap-4 py-4 min-h-0">
                {isTestModeActive() && (
                    <div className="shrink-0 rounded-lg border border-amber-500/25 bg-amber-500/5 px-4 py-3 text-ui-sm font-bold text-amber-600 dark:text-amber-400">
                        {t('audit.demoBanner')}
                    </div>
                )}

                {incomplete && (
                    <div
                        role="alert"
                        className="shrink-0 rounded-lg border border-amber-500/25 bg-amber-500/5 px-4 py-3 text-ui-sm font-bold text-amber-600 dark:text-amber-400"
                    >
                        {t('errors.AUDIT_ERROR')} <span className="font-mono">(AUDIT_INCOMPLETE)</span>
                    </div>
                )}

                {error && (
                    <div className="shrink-0 rounded-lg border border-red-500/25 bg-red-500/5 px-4 py-3 text-ui-base font-bold text-red-500">
                        {error}
                    </div>
                )}

                <div
                    ref={scrollRef}
                    aria-busy={isLoading}
                    className="audit-scroll flex-1 min-h-[320px] rounded-xl border border-border overflow-auto bg-surface"
                >
                    <Table wrapperClassName="overflow-visible" className="table-fixed">
                        <TableHeader>
                            <TableRow>
                                <TableHead className="w-[25%]">{t('audit.columns.time')}</TableHead>
                                <TableHead className="w-[21%]">{t('audit.columns.actor')}</TableHead>
                                <TableHead className="w-[19%]">{t('audit.columns.action')}</TableHead>
                                <TableHead className="w-[22%]">{t('audit.columns.target')}</TableHead>

                                <TableHead className="w-[13%] text-center">{t('audit.columns.result')}</TableHead>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {isLoading ? (
                                <SkeletonRows count={logs.length || AUDIT_PAGE_SIZE} />
                            ) : logs.length === 0 ? (
                                <TableRow>
                                    <TableCell colSpan={5} className="h-[360px] p-0">
                                        <div className="h-full flex flex-col items-center justify-center gap-3 text-muted-foreground">
                                            <ScrollText size={36} className="opacity-25" />
                                            <span className="text-ui-md font-black uppercase tracking-tight">
                                                {t(incomplete ? 'errors.AUDIT_ERROR' : 'audit.emptyTitle')}
                                            </span>
                                            {!incomplete && (
                                                <span className="text-ui-base font-medium">{t('audit.emptyText')}</span>
                                            )}
                                        </div>
                                    </TableCell>
                                </TableRow>
                            ) : (
                                logs.map((event, index) => {
                                    const ok = event.code === 'OK';
                                    return (
                                        <TableRow
                                            key={`${event.ts}-${index}`}
                                            className="h-[58px]"
                                            title={event.details ?? undefined}
                                        >
                                            <TableCell
                                                className="overflow-hidden text-ellipsis whitespace-nowrap font-mono text-ui-label text-muted-foreground"
                                                title={formatLogTime(event.ts, language)}
                                            >
                                                {formatLogTime(event.ts, language)}
                                            </TableCell>
                                            <TableCell className="truncate font-bold text-ui-label" title={event.actor}>
                                                {event.actor}
                                            </TableCell>
                                            <TableCell
                                                className="overflow-hidden text-ellipsis whitespace-nowrap"
                                                title={t(`audit.actions.${event.action}`)}
                                            >
                                                <span
                                                    className={`block truncate text-ui-label font-bold ${actionClasses(event.action, event.code)}`}
                                                >
                                                    {t(`audit.actions.${event.action}`)}
                                                </span>
                                            </TableCell>
                                            <TableCell className="font-mono font-bold text-ui-label">
                                                <div className="truncate uppercase leading-[20px]" title={event.target}>
                                                    {event.target}
                                                </div>
                                                <div className="truncate text-ui-xs text-muted-foreground leading-[18px]">
                                                    {event.flavor
                                                        ? (flavorLabels[event.flavor] ?? event.flavor)
                                                        : t('common.unknown')}
                                                </div>
                                            </TableCell>
                                            <TableCell className="align-middle">
                                                <div className="flex h-full min-h-[22px] items-center justify-center">
                                                    {ok ? (
                                                        <CheckCircle2 size={20} className="text-emerald-500" />
                                                    ) : (
                                                        <span className="flex min-w-0 items-center gap-1.5 text-red-500">
                                                            <XCircle size={20} />
                                                            <span
                                                                className="truncate font-mono text-ui-xs font-bold"
                                                                title={event.code}
                                                            >
                                                                {event.code}
                                                            </span>
                                                        </span>
                                                    )}
                                                </div>
                                            </TableCell>
                                        </TableRow>
                                    );
                                })
                            )}
                        </TableBody>
                    </Table>
                </div>

                <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 px-1 pb-2 pt-1">
                    <span className="text-ui-sm font-bold text-muted-foreground">
                        {isLoading
                            ? t('app.loading')
                            : t('audit.shownOf', { shown: logs.length, total: incomplete ? `?${total}` : total })}
                    </span>
                    <div className="flex items-center gap-1">
                        <button
                            type="button"
                            onClick={() => goToPage(Math.max(0, page - 1))}
                            disabled={isLoading || page === 0}
                            className="h-[34px] rounded-[10px] border border-border bg-surface px-3 text-[13px] font-semibold text-foreground transition-colors hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-40"
                        >
                            {t('audit.pagePrev')}
                        </button>
                        {visiblePages.map((index) => (
                            <button
                                key={index}
                                type="button"
                                aria-current={index === page ? 'page' : undefined}
                                onClick={() => goToPage(index)}
                                disabled={isLoading}
                                className={`h-[34px] min-w-[34px] rounded-[10px] border px-2 text-[13px] font-semibold transition-colors disabled:opacity-40 ${
                                    index === page
                                        ? 'border-primary bg-primary text-primary-foreground'
                                        : 'border-border bg-surface text-foreground hover:bg-surface-hover'
                                }`}
                            >
                                {index + 1}
                            </button>
                        ))}
                        <button
                            type="button"
                            onClick={() => goToPage(Math.min(totalPages - 1, page + 1))}
                            disabled={isLoading || page >= totalPages - 1}
                            className="h-[34px] rounded-[10px] border border-border bg-surface px-3 text-[13px] font-semibold text-foreground transition-colors hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-40"
                        >
                            {t('audit.pageNext')}
                        </button>
                    </div>
                </div>
            </div>
        </PageLayout>
    );
}

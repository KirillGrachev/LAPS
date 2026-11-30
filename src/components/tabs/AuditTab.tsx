import { useLayoutEffect, useRef } from 'react';
import { RefreshCw, FolderOpen, CheckCircle2, XCircle, ScrollText, Loader2 } from '../ui/icons';
import { PageLayout } from '../ui/PageLayout';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../ui/Table';
import { useTranslation } from '../../i18n/index.tsx';
import { isTestModeActive } from '../../lib/ipc';
import { useAuditLogs } from '../../hooks/useAuditLogs';
import { formatLogTime } from '../../lib/format';
import type { AuditAction } from '../../types';

/** Цветовой код действия: успех - нейтральный, ошибка - красный, копирование - янтарный. */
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

export function AuditTab() {
    const { t, language } = useTranslation();
    const { logs, total, page, totalPages, isLoading, error, refresh, setPage, openFolder } = useAuditLogs();
    const scrollRef = useRef<HTMLDivElement>(null);
    const pendingScrollTop = useRef<number | null>(null);
    const wasLoading = useRef(false);

    /** Смена страницы не должна дёргать прокрутку журнала. */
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
                        <RefreshCw size={16} className={isLoading ? 'animate-spin' : ''} />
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
            <div className="w-full max-w-[90rem] mx-auto flex flex-col gap-4 my-auto py-4">
                {isTestModeActive() && (
                    <div className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-4 py-3 text-ui-sm font-bold text-amber-600 dark:text-amber-400">
                        {t('audit.demoBanner')}
                    </div>
                )}

                {error && (
                    <div className="rounded-lg border border-red-500/25 bg-red-500/5 px-4 py-3 text-ui-base font-bold text-red-500">
                        {error}
                    </div>
                )}

                {isLoading && logs.length === 0 ? (
                    <div className="flex-1 flex items-center justify-center gap-3 py-20 text-muted-foreground">
                        <Loader2 size={18} className="animate-spin" />
                        <span className="text-ui-base font-bold">{t('app.loading')}</span>
                    </div>
                ) : logs.length === 0 ? (
                    <div className="flex-1 flex flex-col items-center justify-center gap-3 py-20 text-muted-foreground">
                        <ScrollText size={36} className="opacity-25" />
                        <span className="text-ui-md font-black uppercase tracking-tight">{t('audit.emptyTitle')}</span>
                        <span className="text-ui-base font-medium">{t('audit.emptyText')}</span>
                    </div>
                ) : (
                    <>
                        <div
                            ref={scrollRef}
                            className="shrink-0 min-h-[470px] rounded-xl border border-border overflow-auto bg-surface"
                        >
                            <Table>
                                <TableHeader>
                                    <TableRow>
                                        <TableHead>{t('audit.columns.time')}</TableHead>
                                        <TableHead>{t('audit.columns.actor')}</TableHead>
                                        <TableHead>{t('audit.columns.action')}</TableHead>
                                        <TableHead>{t('audit.columns.target')}</TableHead>
                                        <TableHead>{t('audit.columns.flavor')}</TableHead>
                                        <TableHead className="text-center">{t('audit.columns.result')}</TableHead>
                                        <TableHead>{t('audit.columns.details')}</TableHead>
                                    </TableRow>
                                </TableHeader>
                                <TableBody>
                                    {logs.map((event, index) => {
                                        const ok = event.code === 'OK';
                                        return (
                                            <TableRow key={`${event.ts}-${index}`} className="h-[43px]">
                                                <TableCell className="whitespace-nowrap font-mono text-ui-label text-muted-foreground">
                                                    {formatLogTime(event.ts, language)}
                                                </TableCell>
                                                <TableCell className="font-bold text-ui-label whitespace-nowrap">
                                                    {event.actor}
                                                </TableCell>
                                                <TableCell className="whitespace-nowrap">
                                                    <span
                                                        className={`inline-flex items-center text-ui-label font-bold whitespace-nowrap ${actionClasses(event.action, event.code)}`}
                                                    >
                                                        {t(`audit.actions.${event.action}`)}
                                                    </span>
                                                </TableCell>
                                                <TableCell className="font-mono font-bold text-ui-label uppercase whitespace-nowrap">
                                                    {event.target}
                                                </TableCell>
                                                <TableCell className="text-ui-label text-muted-foreground whitespace-nowrap">
                                                    {event.flavor
                                                        ? (flavorLabels[event.flavor] ?? event.flavor)
                                                        : t('common.unknown')}
                                                </TableCell>
                                                <TableCell className="whitespace-nowrap align-middle">
                                                    <div className="flex h-full min-h-[22px] items-center justify-center">
                                                        {ok ? (
                                                            <CheckCircle2 size={20} className="text-emerald-500" />
                                                        ) : (
                                                            <span className="inline-flex items-center gap-1.5 text-red-500">
                                                                <XCircle size={20} />
                                                                <span className="font-mono text-ui-xs font-bold">
                                                                    {event.code}
                                                                </span>
                                                            </span>
                                                        )}
                                                    </div>
                                                </TableCell>
                                                <TableCell
                                                    className="text-ui-sm text-muted-foreground min-w-[220px] max-w-[360px] overflow-hidden text-ellipsis whitespace-nowrap"
                                                    title={event.details ?? undefined}
                                                >
                                                    {event.details ?? t('common.unknown')}
                                                </TableCell>
                                            </TableRow>
                                        );
                                    })}
                                </TableBody>
                            </Table>
                        </div>

                        <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 px-1 pb-2 pt-1">
                            <span className="text-ui-sm font-bold text-muted-foreground">
                                {t('audit.shownOf', { shown: logs.length, total })}
                                {' · '}
                                {t('audit.pageOf', { page: page + 1, pages: totalPages })}
                            </span>
                            <div className="flex items-center gap-1">
                                <button
                                    type="button"
                                    onClick={() => goToPage(Math.max(0, page - 1))}
                                    disabled={page === 0}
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
                                    disabled={page >= totalPages - 1}
                                    className="h-[34px] rounded-[10px] border border-border bg-surface px-3 text-[13px] font-semibold text-foreground transition-colors hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-40"
                                >
                                    {t('audit.pageNext')}
                                </button>
                            </div>
                        </div>
                    </>
                )}
            </div>
        </PageLayout>
    );
}

import { useEffect, useRef, useState } from 'react';
import { toast } from 'sonner';
import { ArrowRight, ShieldAlert } from '../ui/icons';
import { PageLayout } from '../ui/PageLayout';
import { Input } from '../ui/Input';
import { Button } from '../ui/Button';
import { Select } from '../ui/Select';
import { SWITCH_ANIMATION_MS, Switch } from '../ui/Switch';
import { useTheme } from '../../context/ThemeContext';
import { InterfaceSettings } from './InterfaceSettings';
import { useConfig } from '../../context/ConfigContext';
import { useSession } from '../../context/SessionContext';
import { useTranslation } from '../../i18n/index.tsx';
import { tauriInvoke, toIpcError, dropAllSessions } from '../../lib/ipc';
import { system } from '../../lib/system';
import type { AppConfig, ConnectionTest, SaveConfigRequest } from '../../types';

const CLIPBOARD_OPTIONS = [0, 15, 30, 60, 120];

/** Fields that are actually persisted; schemaVersion is not part of the request. */
function toSaveRequest(config: AppConfig): SaveConfigRequest {
    return {
        theme: config.theme,
        language: config.language,
        ldapUrl: config.ldapUrl,
        baseDn: config.baseDn,
        useStartTls: config.useStartTls,
        allowInvalidTls: config.allowInvalidTls,
        auditEnabled: config.auditEnabled,
        clipboardClearSeconds: config.clipboardClearSeconds,
        testMode: config.testMode,
    };
}

type SettingsView = 'menu' | 'ad' | 'security' | 'interface';

/** Settings menu row: text only, with a navigation arrow. */
function MenuRow({ title, onClick }: { title: string; onClick: () => void }) {
    return (
        <button
            type="button"
            onClick={onClick}
            className="w-full flex items-center gap-4 rounded-2xl border border-border bg-surface px-4 py-4 hover:bg-surface-hover transition-all duration-300 text-left shadow-sm"
        >
            <span className="flex-1 text-ui-md font-bold text-foreground truncate">{title}</span>
            <ArrowRight size={20} className="text-muted-foreground/50 shrink-0" />
        </button>
    );
}

/** Toggle row in the reference-style layout: label on the left, switch on the right. */
function ToggleRow({
    id,
    checked,
    onChange,
    label,
    hint,
    tone = 'primary',
    alert = false,
    disabled,
}: {
    id: string;
    checked: boolean;
    onChange: (value: boolean) => void;
    label: string;
    hint?: string;
    tone?: 'primary' | 'amber';
    alert?: boolean;
    disabled?: boolean;
}) {
    return (
        <div className="flex items-start justify-between gap-6 w-full">
            <div className="flex flex-col gap-1 min-w-0">
                <label
                    htmlFor={id}
                    className="flex items-center gap-1.5 text-ui-label text-foreground font-bold cursor-pointer select-none leading-snug"
                >
                    {alert && <ShieldAlert size={18} className="text-amber-500 shrink-0" />}
                    {label}
                </label>
                {hint && <span className="text-ui-xs text-muted-foreground font-medium leading-snug">{hint}</span>}
            </div>
            <div>
                <Switch id={id} checked={checked} onChange={onChange} disabled={disabled} tone={tone} />
            </div>
        </div>
    );
}

/** Labeled field with hint in the reference-style layout: everything on the left. */
function Field({ id, label, hint, children }: { id: string; label: string; hint?: string; children: React.ReactNode }) {
    return (
        <div className="flex flex-col gap-1.5 w-full">
            <label htmlFor={id} className="text-ui-field-label font-bold text-muted-foreground uppercase ml-1">
                {label}
            </label>
            {children}
            {hint && <span className="text-ui-field-label text-muted-foreground ml-1 leading-snug">{hint}</span>}
        </div>
    );
}

interface SettingsTabProps {
    /** Pre-auth mode: a button to return to login is shown. */
    preAuth?: boolean;
    onBackToLogin?: () => void;
}

/**
 * Settings hub with per-section pages.
 *
 * Autosave: when the draft diverges from the saved config - 600 ms
 * debounce and a silent save; the first render is not saved.
 * my-auto: short content (section menu) is centered vertically like
 * the reference view; long content scrolls from the top.
 */
export function SettingsTab({ preAuth = false, onBackToLogin }: SettingsTabProps) {
    const { previewTheme } = useTheme();
    const { config, saveConfig } = useConfig();
    const { requireReauth } = useSession();
    const { t, language, setLanguage } = useTranslation();

    const [view, setView] = useState<SettingsView>('menu');
    const [draft, setDraft] = useState<SaveConfigRequest>(() => toSaveRequest(config));
    const [dirty, setDirty] = useState(false);
    const [isTesting, setIsTesting] = useState(false);
    const [testResult, setTestResult] = useState<ConnectionTest | null>(null);
    const [testError, setTestError] = useState<string | null>(null);
    const [testModeBusy, setTestModeBusy] = useState(false);
    const [managed, setManaged] = useState(false);
    /** Draft at the moment save completes: tells "everything saved" from "typing continued". */
    const draftRef = useRef<SaveConfigRequest>(draft);

    useEffect(() => {
        let active = true;
        tauriInvoke<{ profile: string | null; revision: number | null } | null>('embedded_profile_meta')
            .then((result) => {
                if (active) setManaged(result != null);
            })
            .catch(() => {
                if (active) setManaged(false);
            });
        return () => {
            active = false;
        };
    }, []);

    useEffect(() => {
        if (managed && (view === 'ad' || view === 'security')) {
            setView('menu');
        }
    }, [managed, view]);

    useEffect(() => {
        draftRef.current = draft;
    }, [draft]);

    // Accept an external config change only when the draft has no unsaved
    // edits: otherwise the save response would overwrite newly typed characters.
    useEffect(() => {
        if (!dirty) setDraft(toSaveRequest(config));
    }, [config, dirty]);

    // Update the ref synchronously: handleTest and autosave must see the
    // latest draft, not the state from before the current render.
    const patch = (partial: Partial<SaveConfigRequest>) => {
        const next = { ...draftRef.current, ...partial };
        draftRef.current = next;
        setDraft(next);
        setDirty(true);
    };

    /** LDAP scheme check: an incomplete address is not saved - it would trigger false toasts. */
    const hasCompleteLdapUrl = (value: string) => {
        const url = value.trim();
        return url === '' || /^ldaps?:\/\//i.test(url);
    };

    useEffect(() => {
        if (!dirty) return;
        if (JSON.stringify(draft) === JSON.stringify(toSaveRequest(config))) {
            setDirty(false);
            return;
        }
        if (!hasCompleteLdapUrl(draft.ldapUrl)) return;
        const timer = window.setTimeout(async () => {
            const saved = await saveConfig(draftRef.current, { silent: true });
            if (!saved) return;
            // While the save was running, the user may have kept typing.
            if (JSON.stringify(draftRef.current) === JSON.stringify(toSaveRequest(saved))) {
                setDirty(false);
            }
        }, 600);
        return () => window.clearTimeout(timer);
    }, [draft, dirty, config, saveConfig]);

    /**
     * Test mode applies immediately: the config is saved and sessions of
     * both transports (real and demo) are dropped - login is performed
     * again against the current data source. On save failure, revert the toggle.
     */
    const handleTestMode = async (value: boolean) => {
        if (testModeBusy || value === config.testMode) return;
        setTestModeBusy(true);
        patch({ testMode: value });
        const saved = await saveConfig(draftRef.current, { silent: true });
        setTestModeBusy(false);
        if (!saved) {
            patch({ testMode: config.testMode });
            return;
        }
        // Let the toggle knob finish its animation, otherwise the login screen
        // appears in the same frame and the motion looks abrupt.
        await new Promise((resolve) => window.setTimeout(resolve, SWITCH_ANIMATION_MS));
        await dropAllSessions();
        requireReauth();
    };

    const handleTest = async () => {
        setIsTesting(true);
        setTestResult(null);
        setTestError(null);
        try {
            // The test must run against the current fields, not the stale config.json.
            const saved = await saveConfig(draftRef.current, { silent: true });
            if (!saved) {
                setTestError(t('settings.saveError'));
                return;
            }
            if (JSON.stringify(draftRef.current) === JSON.stringify(toSaveRequest(saved))) {
                setDirty(false);
            }
            const result = await tauriInvoke<ConnectionTest>('test_ldap_connection');
            setTestResult(result);
            // rootDSE knows the domain root: if Base DN is empty, fill it in
            // immediately instead of a separate confusing hint button.
            if (!draftRef.current.baseDn.trim() && result.defaultNamingContext) {
                patch({ baseDn: result.defaultNamingContext });
            }
        } catch (err) {
            setTestError(toIpcError(err).message);
        } finally {
            setIsTesting(false);
        }
    };

    const authModeLabel = (mode: ConnectionTest['authMode']) =>
        mode === 'integrated'
            ? t('settings.ad.authModeIntegrated')
            : mode === 'account'
              ? t('settings.ad.authModeAccount')
              : t('settings.ad.authModeAnonymous');

    const viewTitles: Record<SettingsView, string> = {
        menu: t('settings.title'),
        ad: t('settings.ad.title'),
        security: t('settings.security.title'),
        interface: t('settings.interface.title'),
    };

    return (
        <PageLayout
            id="settings"
            title={viewTitles[view]}
            onBack={view !== 'menu' ? () => setView('menu') : preAuth ? onBackToLogin : undefined}
            backLabel={view !== 'menu' ? t('settings.back') : t('auth.title')}
            contentClassName="overflow-y-auto scrollbar-hide p-4 sm:p-6"
        >
            <div className="shrink-0 w-full max-w-[600px] mx-auto my-auto flex flex-col gap-5 py-6">
                {view === 'menu' && (
                    <div className="flex flex-col gap-3">
                        {!managed && <MenuRow title={t('settings.ad.title')} onClick={() => setView('ad')} />}
                        {!managed && (
                            <MenuRow title={t('settings.security.title')} onClick={() => setView('security')} />
                        )}
                        <MenuRow title={t('settings.interface.title')} onClick={() => setView('interface')} />
                    </div>
                )}

                {view === 'ad' && !managed && (
                    <div className="flex flex-col gap-5">
                        <div className="bg-surface border border-border rounded-[16px] p-[16px] shadow-sm flex items-center justify-between gap-[16px]">
                            <div className="flex flex-col gap-0.5 min-w-0 pr-4">
                                <span className="text-ui-label font-bold text-foreground leading-snug">
                                    {t('settings.ad.testModeLabel')}
                                </span>
                                <span className="text-ui-xs text-muted-foreground leading-snug">
                                    {t('settings.ad.testModeDesc')}
                                </span>
                            </div>
                            <Switch
                                id="testMode"
                                checked={draft.testMode}
                                onChange={(value) => void handleTestMode(value)}
                                ariaLabel={t('settings.ad.testModeLabel')}
                                tone="amber"
                            />
                        </div>

                        <div className="flex flex-col gap-3 bg-surface border border-border rounded-[16px] p-[16px] shadow-sm">
                            <Field id="ldapUrl" label={t('settings.ad.ldapUrlLabel')}>
                                <Input
                                    id="ldapUrl"
                                    type="text"
                                    value={draft.ldapUrl}
                                    onChange={(e) => patch({ ldapUrl: e.target.value })}
                                    placeholder={t('settings.ad.ldapUrlPlaceholder')}
                                    className="w-full h-[40px]"
                                    autoComplete="off"
                                    spellCheck={false}
                                />
                            </Field>

                            <Field id="baseDn" label={t('settings.ad.baseDnLabel')} hint={t('settings.ad.baseDnHint')}>
                                <Input
                                    id="baseDn"
                                    type="text"
                                    value={draft.baseDn}
                                    onChange={(e) => patch({ baseDn: e.target.value })}
                                    placeholder={t('settings.ad.baseDnPlaceholder')}
                                    className="w-full h-[40px]"
                                    autoComplete="off"
                                    spellCheck={false}
                                />
                            </Field>

                            <div className="flex flex-col gap-4 pt-3 border-t border-border/60">
                                <ToggleRow
                                    id="invalidTls"
                                    checked={draft.allowInvalidTls}
                                    onChange={(value) => patch({ allowInvalidTls: value })}
                                    label={t('settings.ad.invalidTlsLabel')}
                                    hint={t('settings.ad.invalidTlsHint')}
                                    tone="amber"
                                    alert
                                />
                            </div>

                            <div className="flex flex-col items-center gap-3 pt-3 border-t border-border/60">
                                <Button
                                    type="button"
                                    variant="primary"
                                    onClick={() => void handleTest()}
                                    disabled={isTesting || (!draft.ldapUrl && !draft.testMode)}
                                    className="h-11 min-w-[220px] px-6 text-ui-md font-bold"
                                >
                                    {isTesting ? t('settings.ad.testingBtn') : t('settings.ad.testBtn')}
                                </Button>

                                {testError && (
                                    <div className="w-full rounded-lg bg-red-500/[0.08] px-4 py-3 flex flex-col gap-1">
                                        <span className="text-ui-label font-black text-red-500">
                                            {t('settings.ad.testFailedTitle')}
                                        </span>
                                        <span className="text-ui-sm text-muted-foreground font-medium break-words">
                                            {testError}
                                        </span>
                                    </div>
                                )}

                                {testResult && (
                                    <div className="w-full rounded-lg bg-emerald-500/[0.08] px-4 py-3 flex flex-col items-center gap-1.5 text-center">
                                        <span className="text-ui-label font-black text-emerald-600 dark:text-emerald-400">
                                            {t('settings.ad.testOkTitle')}
                                        </span>
                                        <span className="text-ui-sm text-muted-foreground font-bold">
                                            {t('settings.ad.testOkText', {
                                                ms: testResult.bindMs,
                                                server: testResult.serverDnsName ?? '?',
                                            })}
                                            {', '}
                                            {authModeLabel(testResult.authMode)}
                                        </span>
                                    </div>
                                )}
                            </div>
                        </div>
                    </div>
                )}

                {view === 'security' && !managed && (
                    <div className="flex flex-col gap-5 bg-surface rounded-2xl p-6">
                        <ToggleRow
                            id="audit"
                            checked={draft.auditEnabled}
                            onChange={(value) => patch({ auditEnabled: value })}
                            label={t('settings.security.auditLabel')}
                        />

                        <div className="flex items-start justify-between gap-6 w-full pt-3 border-t border-border/60">
                            <div className="flex flex-col gap-1 min-w-0">
                                <label
                                    htmlFor="clipboardClear"
                                    className="text-ui-label text-foreground font-bold leading-snug"
                                >
                                    {t('settings.security.clipboardLabel')}
                                </label>
                                <span className="text-ui-xs text-muted-foreground font-medium leading-snug">
                                    {t('settings.security.clipboardHint')}
                                </span>
                            </div>
                            <Select
                                id="clipboardClear"
                                className="w-[180px] shrink-0"
                                value={draft.clipboardClearSeconds}
                                options={CLIPBOARD_OPTIONS.map((seconds) => ({
                                    value: seconds,
                                    label:
                                        seconds === 0
                                            ? t('settings.security.clipboardOff')
                                            : t('settings.security.clipboardSeconds', { seconds }),
                                }))}
                                onChange={(value) => patch({ clipboardClearSeconds: value })}
                            />
                        </div>

                        <div className="w-full flex flex-wrap justify-center gap-2 pt-3 border-t border-border/60">
                            <button
                                type="button"
                                onClick={() => {
                                    void system.openAuditFolder().catch((err) => {
                                        toast.error(toIpcError(err).message, { id: 'audit-folder-error' });
                                    });
                                }}
                                className="inline-flex items-center gap-2 px-4 py-2 text-ui-xs font-bold uppercase tracking-tight text-muted-foreground hover:text-primary transition-colors bg-input rounded-lg"
                            >
                                {t('settings.security.openAuditFolderBtn')}
                            </button>
                            <button
                                type="button"
                                onClick={() => {
                                    void system
                                        .collectDiagnostics()
                                        .then((path) => {
                                            if (path)
                                                toast.success(t('settings.security.diagnosticsSaved'), {
                                                    id: 'diagnostics',
                                                });
                                        })
                                        .catch((err) => {
                                            toast.error(toIpcError(err).message, { id: 'diagnostics-error' });
                                        });
                                }}
                                className="inline-flex items-center gap-2 px-4 py-2 text-ui-xs font-bold uppercase tracking-tight text-muted-foreground hover:text-primary transition-colors bg-input rounded-lg"
                            >
                                {t('settings.security.diagnosticsBtn')}
                            </button>
                        </div>
                    </div>
                )}

                {view === 'interface' && (
                    <InterfaceSettings
                        theme={draft.theme}
                        language={language}
                        onTheme={(value) => {
                            previewTheme(value);
                            patch({ theme: value });
                        }}
                        onLanguage={(value) => {
                            void setLanguage(value);
                            patch({ language: value });
                        }}
                    />
                )}
            </div>
        </PageLayout>
    );
}

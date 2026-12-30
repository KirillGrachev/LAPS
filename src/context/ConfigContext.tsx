import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { toast } from 'sonner';
import type { AppConfig, SaveConfigRequest } from '../types';
import { tauriInvoke, toIpcError, setTestModeActive } from '../lib/ipc';
import { applyLanguage, t } from '../i18n/index.tsx';

const DEFAULT_CONFIG: AppConfig = {
    schemaVersion: 1,
    theme: 'system',
    language: 'ru',
    ldapUrl: '',
    baseDn: '',
    useStartTls: false,
    allowInvalidTls: false,
    auditEnabled: true,
    clipboardClearSeconds: 30,
    testMode: false,
};

interface ConfigContextType {
    config: AppConfig;
    saveConfig: (next: SaveConfigRequest, options?: { silent?: boolean }) => Promise<AppConfig | null>;
    refresh: () => Promise<void>;
    isLoaded: boolean;
}

const ConfigContext = createContext<ConfigContextType | undefined>(undefined);

export function ConfigProvider({ children }: { children: React.ReactNode }) {
    const [config, setConfig] = useState<AppConfig>(DEFAULT_CONFIG);
    const [isLoaded, setIsLoaded] = useState(false);
    // Serialize reads as well as writes so an earlier load cannot restore
    // stale settings (including the selected transport) after a newer save.
    const operationChain = useRef<Promise<void>>(Promise.resolve());

    const enqueue = useCallback(<T,>(operation: () => Promise<T>): Promise<T> => {
        const request = operationChain.current.then(operation);
        // Keep the queue usable even if an operation rejects.
        operationChain.current = request.then(
            () => undefined,
            () => undefined,
        );
        return request;
    }, []);

    const applyConfig = useCallback((loaded: AppConfig) => {
        const merged = { ...DEFAULT_CONFIG, ...loaded };
        setTestModeActive(merged.testMode === true);
        applyLanguage(merged.language);
        setConfig(merged);
        return merged;
    }, []);

    const refresh = useCallback(
        () =>
            enqueue(async () => {
                try {
                    const loaded = await tauriInvoke<AppConfig>('load_config');
                    applyConfig(loaded);
                } catch (err) {
                    toast.error(toIpcError(err).message, { id: 'config-load-error' });
                } finally {
                    setIsLoaded(true);
                }
            }),
        [applyConfig, enqueue],
    );

    useEffect(() => {
        void refresh();
    }, [refresh]);

    const saveConfig = useCallback(
        (next: SaveConfigRequest, options?: { silent?: boolean }) =>
            enqueue(async () => {
                try {
                    const saved = await tauriInvoke<AppConfig>('save_config', { config: next });
                    const merged = applyConfig(saved);
                    if (!options?.silent) {
                        toast.success(t('settings.saveSuccess'), { id: 'config-save' });
                    }
                    return merged;
                } catch (err) {
                    const ipcError = toIpcError(err);
                    toast.error(ipcError.message || t('settings.saveError'), { id: 'config-save' });
                    return null;
                }
            }),
        [applyConfig, enqueue],
    );

    return (
        <ConfigContext.Provider value={{ config, saveConfig, refresh, isLoaded }}>{children}</ConfigContext.Provider>
    );
}

export function useConfig() {
    const context = useContext(ConfigContext);
    if (context === undefined) {
        throw new Error('useConfig must be used within a ConfigProvider');
    }
    return context;
}

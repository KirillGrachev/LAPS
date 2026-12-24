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
    /** Полное сохранение конфигурации (кнопка «Сохранить» в настройках). */
    saveConfig: (next: SaveConfigRequest, options?: { silent?: boolean }) => Promise<AppConfig | null>;
    /** Перечитать конфигурацию с бэкенда. */
    refresh: () => Promise<void>;
    isLoaded: boolean;
}

const ConfigContext = createContext<ConfigContextType | undefined>(undefined);

export function ConfigProvider({ children }: { children: React.ReactNode }) {
    const [config, setConfig] = useState<AppConfig>(DEFAULT_CONFIG);
    const [isLoaded, setIsLoaded] = useState(false);
    /** Очередь сохранений: не даём более старым ответам перезаписать новые. */
    const saveChain = useRef<Promise<AppConfig | null>>(Promise.resolve(null));
    /** Порядок refresh: устаревшие ответы (более ранние запросы) игнорируем. */
    const refreshSeq = useRef(0);

    const refresh = useCallback(async () => {
        const seq = ++refreshSeq.current;
        try {
            const loaded = await tauriInvoke<AppConfig>('load_config');
            if (seq !== refreshSeq.current) return;
            const merged = { ...DEFAULT_CONFIG, ...loaded };
            setTestModeActive(merged.testMode === true);
            applyLanguage(merged.language);
            setConfig(merged);
        } catch (err) {
            if (seq !== refreshSeq.current) return;
            console.error('Не удалось загрузить конфигурацию:', err);
            toast.error(toIpcError(err).message, { id: 'config-load-error' });
        } finally {
            if (seq === refreshSeq.current) {
                setIsLoaded(true);
            }
        }
    }, []);

    useEffect(() => {
        void refresh();
    }, [refresh]);

    const saveConfig = useCallback(async (next: SaveConfigRequest, options?: { silent?: boolean }) => {
        const request = saveChain.current.then(() => tauriInvoke<AppConfig>('save_config', { config: next }));
        saveChain.current = request.catch(() => null);
        try {
            const saved = await request;
            const merged = { ...DEFAULT_CONFIG, ...saved };
            setTestModeActive(merged.testMode === true);
            applyLanguage(merged.language);
            setConfig(merged);
            if (!options?.silent) {
                toast.success(t('settings.saveSuccess'), { id: 'config-save' });
            }
            return merged;
        } catch (err) {
            const ipcError = toIpcError(err);
            toast.error(ipcError.message || t('settings.saveError'), { id: 'config-save' });
            return null;
        }
    }, []);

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

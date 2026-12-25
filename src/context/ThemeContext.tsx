import React, { createContext, useContext, useEffect, useRef, useState } from 'react';
import { useConfig } from './ConfigContext';
import type { Theme } from '../types';

interface ThemeContextType {
    theme: Theme;
    resolvedTheme: 'light' | 'dark';
    previewTheme: (theme: Theme) => void;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

function resolveTheme(theme: Theme): 'light' | 'dark' {
    if (theme !== 'system') return theme === 'dark' ? 'dark' : 'light';
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

/**
 * Theme is fully driven by backend config (`config.theme`): a change in
 * settings persists the config, which is applied here.
 */
export function ThemeProvider({ children }: { children: React.ReactNode }) {
    const { config, isLoaded } = useConfig();
    const theme = config.theme;
    const [resolvedTheme, setResolvedTheme] = useState<'light' | 'dark'>('light');
    const isInitialMount = useRef(true);
    const transitionTimer = useRef<number | undefined>(undefined);

    /** Applies the theme instantly, before the config is saved. */
    const previewTheme = (next: Theme) => {
        const root = window.document.documentElement;
        const nextResolved = resolveTheme(next);
        setResolvedTheme(nextResolved);
        root.classList.add('theme-transitioning');
        root.classList.toggle('dark', nextResolved === 'dark');
        window.clearTimeout(transitionTimer.current);
        transitionTimer.current = window.setTimeout(() => root.classList.remove('theme-transitioning'), 500);
    };

    useEffect(() => {
        if (!isLoaded) return;

        const root = window.document.documentElement;
        const updateTheme = () => {
            const currentResolved = resolveTheme(theme);

            setResolvedTheme(currentResolved);

            const isChanging = (currentResolved === 'dark') !== root.classList.contains('dark');
            if (isChanging && !isInitialMount.current) {
                root.classList.add('theme-transitioning');
                window.clearTimeout(transitionTimer.current);
                transitionTimer.current = window.setTimeout(() => root.classList.remove('theme-transitioning'), 500);
            }

            if (currentResolved === 'dark') {
                root.classList.add('dark');
            } else {
                root.classList.remove('dark');
            }
        };

        updateTheme();
        isInitialMount.current = false;

        const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
        const handleChange = () => {
            if (theme === 'system') updateTheme();
        };
        mediaQuery.addEventListener('change', handleChange);
        return () => mediaQuery.removeEventListener('change', handleChange);
    }, [theme, isLoaded]);

    // Transition timer cleanup only on unmount: cleaning up the main effect
    // would break the preview -> save flow (theme-transitioning would stay
    // forever after the config is saved).
    useEffect(() => () => window.clearTimeout(transitionTimer.current), []);

    return <ThemeContext.Provider value={{ theme, resolvedTheme, previewTheme }}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
    const context = useContext(ThemeContext);
    if (context === undefined) {
        throw new Error('useTheme must be used within a ThemeProvider');
    }
    return context;
}

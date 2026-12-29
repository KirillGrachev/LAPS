import React, { createContext, useContext, useEffect, useRef, useState } from 'react';
import { useConfig } from './ConfigContext';
import type { Theme } from '../types';

interface ThemeContextType {
    theme: Theme;
    resolvedTheme: 'light' | 'dark';
    previewTheme: (theme: Theme) => void;
    /** True once the saved theme has been applied at least once. */
    themeReady: boolean;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

export const THEME_CACHE_KEY = 'kmaruda-laps-theme';

function resolveTheme(theme: Theme): 'light' | 'dark' {
    if (theme !== 'system') return theme === 'dark' ? 'dark' : 'light';
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function readCachedTheme(): 'light' | 'dark' | null {
    try {
        const cached = window.localStorage.getItem(THEME_CACHE_KEY);
        return cached === 'dark' || cached === 'light' ? cached : null;
    } catch {
        return null;
    }
}

export function cacheResolvedTheme(resolved: 'light' | 'dark') {
    try {
        window.localStorage.setItem(THEME_CACHE_KEY, resolved);
    } catch {
        // Storage may be unavailable; the cache is only a startup optimization.
    }
}

/**
 * Applies the cached theme (or the OS preference when nothing is cached)
 * synchronously before React renders, so a dark session never flashes light.
 */
export function applyThemeBootstrap(): 'light' | 'dark' {
    const resolved = readCachedTheme() ?? resolveTheme('system');
    const root = window.document.documentElement;
    root.classList.toggle('dark', resolved === 'dark');
    root.style.colorScheme = resolved;
    return resolved;
}

/**
 * Theme is fully driven by backend config (`config.theme`): a change in
 * settings persists the config, which is applied here.
 */
export function ThemeProvider({ children }: { children: React.ReactNode }) {
    const { config, isLoaded } = useConfig();
    const theme = config.theme;
    const [resolvedTheme, setResolvedTheme] = useState<'light' | 'dark'>('light');
    const [themeReady, setThemeReady] = useState(false);
    const isInitialMount = useRef(true);
    const transitionTimer = useRef<number | undefined>(undefined);

    /** Applies the theme instantly, before the config is saved. */
    const previewTheme = (next: Theme) => {
        const root = window.document.documentElement;
        const nextResolved = resolveTheme(next);
        setResolvedTheme(nextResolved);
        root.classList.add('theme-transitioning');
        root.classList.toggle('dark', nextResolved === 'dark');
        root.style.colorScheme = nextResolved;
        cacheResolvedTheme(nextResolved);
        setThemeReady(true);
        window.clearTimeout(transitionTimer.current);
        transitionTimer.current = window.setTimeout(() => root.classList.remove('theme-transitioning'), 500);
    };

    useEffect(() => {
        if (!isLoaded) return;

        const root = window.document.documentElement;
        const updateTheme = () => {
            const currentResolved = resolveTheme(theme);

            setResolvedTheme(currentResolved);
            cacheResolvedTheme(currentResolved);
            setThemeReady(true);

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
            root.style.colorScheme = currentResolved;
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

    return (
        <ThemeContext.Provider value={{ theme, resolvedTheme, previewTheme, themeReady }}>
            {children}
        </ThemeContext.Provider>
    );
}

export function useTheme() {
    const context = useContext(ThemeContext);
    if (context === undefined) {
        throw new Error('useTheme must be used within a ThemeProvider');
    }
    return context;
}

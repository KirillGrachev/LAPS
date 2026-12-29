import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';

// The provider reads the saved theme from config; hoisted state lets each
// test flip `isLoaded`/`theme` before or during a render.
const configState = vi.hoisted(() => ({
    theme: 'light' as 'light' | 'dark' | 'system',
    isLoaded: false,
}));

vi.mock('../ConfigContext', () => ({
    useConfig: () => ({ config: { theme: configState.theme }, isLoaded: configState.isLoaded }),
}));

import {
    THEME_CACHE_KEY,
    ThemeProvider,
    applyThemeBootstrap,
    cacheResolvedTheme,
    readCachedTheme,
    useTheme,
} from '../ThemeContext';

function stubMatchMedia(matches: boolean) {
    vi.stubGlobal(
        'matchMedia',
        vi.fn((query: string) => ({
            matches,
            media: query,
            addEventListener: () => undefined,
            removeEventListener: () => undefined,
            dispatchEvent: () => false,
        })),
    );
}

function ThemeProbe() {
    const { themeReady, resolvedTheme, previewTheme } = useTheme();
    return (
        <div>
            <span data-testid="ready">{String(themeReady)}</span>
            <span data-testid="resolved">{resolvedTheme}</span>
            <button type="button" onClick={() => previewTheme('dark')}>
                preview dark
            </button>
        </div>
    );
}

function renderTheme() {
    return render(
        <ThemeProvider>
            <ThemeProbe />
        </ThemeProvider>,
    );
}

beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.classList.remove('dark', 'theme-transitioning');
    document.documentElement.style.colorScheme = '';
    configState.theme = 'light';
    configState.isLoaded = false;
});

afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
});

describe('readCachedTheme', () => {
    it('returns null when nothing is cached', () => {
        expect(readCachedTheme()).toBeNull();
    });

    it('returns the cached theme', () => {
        window.localStorage.setItem(THEME_CACHE_KEY, 'dark');
        expect(readCachedTheme()).toBe('dark');
        window.localStorage.setItem(THEME_CACHE_KEY, 'light');
        expect(readCachedTheme()).toBe('light');
    });

    it('rejects a cached value that is not a theme', () => {
        window.localStorage.setItem(THEME_CACHE_KEY, 'purple');
        expect(readCachedTheme()).toBeNull();
    });

    it('returns null when storage throws', () => {
        vi.spyOn(window.localStorage, 'getItem').mockImplementation(() => {
            throw new Error('storage unavailable');
        });
        expect(readCachedTheme()).toBeNull();
    });
});

describe('cacheResolvedTheme', () => {
    it('stores the resolved theme under the cache key', () => {
        cacheResolvedTheme('dark');
        expect(window.localStorage.getItem(THEME_CACHE_KEY)).toBe('dark');
    });

    it('swallows storage errors', () => {
        vi.spyOn(window.localStorage, 'setItem').mockImplementation(() => {
            throw new Error('storage unavailable');
        });
        expect(() => cacheResolvedTheme('light')).not.toThrow();
    });
});

describe('applyThemeBootstrap', () => {
    it('falls back to the OS preference when nothing is cached', () => {
        stubMatchMedia(false);
        expect(applyThemeBootstrap()).toBe('light');
        expect(document.documentElement.classList.contains('dark')).toBe(false);
        expect(document.documentElement.style.colorScheme).toBe('light');
    });

    it('applies the cached theme and skips the OS lookup', () => {
        window.localStorage.setItem(THEME_CACHE_KEY, 'dark');
        vi.stubGlobal(
            'matchMedia',
            vi.fn(() => {
                throw new Error('matchMedia must not be consulted when a cached theme exists');
            }),
        );
        expect(applyThemeBootstrap()).toBe('dark');
        expect(document.documentElement.classList.contains('dark')).toBe(true);
        expect(document.documentElement.style.colorScheme).toBe('dark');
    });

    it('prefers the cache over the OS preference', () => {
        window.localStorage.setItem(THEME_CACHE_KEY, 'light');
        stubMatchMedia(true);
        expect(applyThemeBootstrap()).toBe('light');
        expect(document.documentElement.classList.contains('dark')).toBe(false);
        expect(document.documentElement.style.colorScheme).toBe('light');
    });
});

describe('ThemeProvider', () => {
    it('does not mark the theme ready before the config loads', () => {
        stubMatchMedia(false);
        renderTheme();
        expect(screen.getByTestId('ready').textContent).toBe('false');
        expect(document.documentElement.classList.contains('dark')).toBe(false);
        expect(document.documentElement.style.colorScheme).toBe('');
    });

    it('marks the theme ready and applies the saved theme', () => {
        stubMatchMedia(false);
        configState.isLoaded = true;
        configState.theme = 'dark';
        renderTheme();
        expect(screen.getByTestId('ready').textContent).toBe('true');
        expect(document.documentElement.classList.contains('dark')).toBe(true);
        expect(document.documentElement.style.colorScheme).toBe('dark');
        expect(window.localStorage.getItem(THEME_CACHE_KEY)).toBe('dark');
    });

    it('removes the dark class for a light config', () => {
        stubMatchMedia(false);
        document.documentElement.classList.add('dark');
        configState.isLoaded = true;
        configState.theme = 'light';
        renderTheme();
        expect(screen.getByTestId('ready').textContent).toBe('true');
        expect(document.documentElement.classList.contains('dark')).toBe(false);
        expect(document.documentElement.style.colorScheme).toBe('light');
    });

    it('marks ready only after the config loads', () => {
        stubMatchMedia(false);
        const { rerender } = renderTheme();
        expect(screen.getByTestId('ready').textContent).toBe('false');
        configState.isLoaded = true;
        configState.theme = 'dark';
        rerender(
            <ThemeProvider>
                <ThemeProbe />
            </ThemeProvider>,
        );
        expect(screen.getByTestId('ready').textContent).toBe('true');
        expect(document.documentElement.classList.contains('dark')).toBe(true);
    });

    it('applies the theme instantly on preview', () => {
        stubMatchMedia(false);
        renderTheme();
        expect(screen.getByTestId('ready').textContent).toBe('false');
        fireEvent.click(screen.getByRole('button'));
        expect(screen.getByTestId('ready').textContent).toBe('true');
        expect(document.documentElement.classList.contains('dark')).toBe(true);
        expect(document.documentElement.style.colorScheme).toBe('dark');
        expect(window.localStorage.getItem(THEME_CACHE_KEY)).toBe('dark');
    });
});

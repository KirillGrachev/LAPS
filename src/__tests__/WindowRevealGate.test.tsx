import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render } from '@testing-library/react';

// App.tsx pulls in providers, layout and i18n at module scope; the gate is
// rendered standalone, so every import is replaced with a minimal stub.
const configState = vi.hoisted(() => ({ isLoaded: false }));
const themeState = vi.hoisted(() => ({ themeReady: false }));
const showMainWindow = vi.hoisted(() => vi.fn());

vi.mock('../context/ThemeContext', () => ({
    ThemeProvider: ({ children }: any) => children,
    useTheme: () => themeState,
}));
vi.mock('../context/ConfigContext', () => ({
    ConfigProvider: ({ children }: any) => children,
    useConfig: () => configState,
}));
vi.mock('../context/SearchContext', () => ({
    SearchProvider: ({ children }: any) => children,
}));
vi.mock('../context/SessionContext', () => ({
    SessionProvider: ({ children }: any) => children,
    useSession: () => ({ session: null, checking: false }),
}));
vi.mock('../i18n/index.tsx', () => ({
    I18nProvider: ({ children }: any) => children,
    useTranslation: () => ({ t: (key: string) => key }),
}));
vi.mock('../components/layout/TitleBar', () => ({ TitleBar: () => null }));
vi.mock('../components/layout/Sidebar', () => ({ Sidebar: () => null }));
vi.mock('../components/ErrorBoundary', () => ({ ErrorBoundary: ({ children }: any) => children }));
vi.mock('../components/auth/LoginScreen', () => ({ LoginScreen: () => null }));
vi.mock('../components/ui/Logo', () => ({ Logo: () => null }));
vi.mock('sonner', () => ({ Toaster: () => null }));
vi.mock('motion/react', () => ({ MotionConfig: ({ children }: any) => children }));
vi.mock('../lib/system', () => ({ system: { showMainWindow } }));

import { WindowRevealGate } from '../App';

// Fake frames tracked by id so cancelAnimationFrame actually drops pending
// callbacks; flushFrames runs one generation of frames (callbacks scheduled
// during it stay pending until the next flush).
let nextFrameId = 1;
let pendingFrames = new Map<number, FrameRequestCallback>();

function installFakeRaf() {
    nextFrameId = 1;
    pendingFrames = new Map();
    vi.stubGlobal(
        'requestAnimationFrame',
        vi.fn((callback: FrameRequestCallback) => {
            const id = nextFrameId++;
            pendingFrames.set(id, callback);
            return id;
        }),
    );
    vi.stubGlobal(
        'cancelAnimationFrame',
        vi.fn((id: number) => {
            pendingFrames.delete(id);
        }),
    );
}

function flushFrames() {
    const callbacks = [...pendingFrames.values()];
    pendingFrames.clear();
    for (const callback of callbacks) callback(0);
}

beforeEach(() => {
    configState.isLoaded = false;
    themeState.themeReady = false;
    showMainWindow.mockClear();
    installFakeRaf();
});

afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
});

describe('WindowRevealGate', () => {
    it('renders nothing and schedules no reveal while the config is not loaded', () => {
        themeState.themeReady = true;
        const { container } = render(<WindowRevealGate />);
        expect(container.innerHTML).toBe('');
        flushFrames();
        flushFrames();
        expect(showMainWindow).not.toHaveBeenCalled();
        expect(pendingFrames.size).toBe(0);
    });

    it('schedules no reveal while the theme is not ready', () => {
        configState.isLoaded = true;
        const { container } = render(<WindowRevealGate />);
        expect(container.innerHTML).toBe('');
        flushFrames();
        flushFrames();
        expect(showMainWindow).not.toHaveBeenCalled();
        expect(pendingFrames.size).toBe(0);
    });

    it('reveals only after two frames once both gates are open', () => {
        configState.isLoaded = true;
        themeState.themeReady = true;
        render(<WindowRevealGate />);

        expect(pendingFrames.size).toBe(1);
        flushFrames();
        expect(showMainWindow).not.toHaveBeenCalled();
        expect(pendingFrames.size).toBe(1);

        flushFrames();
        expect(showMainWindow).toHaveBeenCalledTimes(1);
        expect(pendingFrames.size).toBe(0);

        flushFrames();
        expect(showMainWindow).toHaveBeenCalledTimes(1);
    });

    it('cancels the pending reveal on unmount before the second frame', () => {
        configState.isLoaded = true;
        themeState.themeReady = true;
        render(<WindowRevealGate />);
        flushFrames();
        expect(pendingFrames.size).toBe(1);

        cleanup();
        expect(pendingFrames.size).toBe(0);
        flushFrames();
        expect(showMainWindow).not.toHaveBeenCalled();
    });
});

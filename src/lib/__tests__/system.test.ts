import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/** Ordered record of side effects so the handshake ordering can be asserted. */
const mockOrder: string[] = [];

const mockWin = {
    show: vi.fn(async () => {
        mockOrder.push('show');
    }),
    setFocus: vi.fn(async () => {
        mockOrder.push('focus');
    }),
};

const mockGetCurrentWindow = vi.fn(() => mockWin);

vi.mock('@tauri-apps/api/window', () => ({
    getCurrentWindow: mockGetCurrentWindow,
}));

// system.ts keeps a module-level idempotency guard, so every test needs a
// fresh module instance instead of a shared one.
let system: typeof import('../system').system;

let rafQueue: FrameRequestCallback[] = [];

function installFakeRaf() {
    rafQueue = [];
    vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
        rafQueue.push(cb);
        return rafQueue.length;
    });
    vi.stubGlobal('cancelAnimationFrame', () => {});
}

function flushFrames() {
    while (rafQueue.length > 0) {
        const cb = rafQueue.shift()!;
        cb(0);
    }
}

/** Let pending microtasks (dynamic import, promise chains) run. */
const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

beforeEach(async () => {
    vi.resetModules();
    ({ system } = await import('../system'));

    mockOrder.length = 0;
    mockWin.show.mockClear();
    mockWin.show.mockImplementation(async () => {
        mockOrder.push('show');
    });
    mockWin.setFocus.mockClear();
    mockWin.setFocus.mockImplementation(async () => {
        mockOrder.push('focus');
    });
    mockGetCurrentWindow.mockClear();
    mockGetCurrentWindow.mockImplementation(() => mockWin);

    window.__TAURI_INTERNALS__ = {};
    delete window.__TAURI__;
    document.body.classList.remove('app-revealed');
    installFakeRaf();

    // Record the reveal while keeping the real class mutation intact.
    vi.spyOn(document.body.classList, 'add').mockImplementation((...tokens: string[]) => {
        mockOrder.push('reveal');
        DOMTokenList.prototype.add.apply(document.body.classList, tokens);
    });
});

afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    delete window.__TAURI_INTERNALS__;
    document.body.classList.remove('app-revealed');
});

describe('system.showMainWindow', () => {
    it('reveals before show and focuses exactly once', async () => {
        const done = system.showMainWindow();

        // Dynamic import resolves, reveal runs while hidden, show waits a frame.
        await tick();
        expect(mockOrder).toEqual(['reveal']);
        expect(mockWin.show).not.toHaveBeenCalled();
        expect(mockWin.setFocus).not.toHaveBeenCalled();

        flushFrames();
        await done;

        expect(mockOrder).toEqual(['reveal', 'show', 'focus']);
        expect(mockWin.show).toHaveBeenCalledTimes(1);
        expect(mockWin.setFocus).toHaveBeenCalledTimes(1);
        expect(document.body.classList.contains('app-revealed')).toBe(true);
    });

    it('runs the handshake only once when called twice in parallel', async () => {
        const first = system.showMainWindow();
        const second = system.showMainWindow();

        await tick();
        flushFrames();
        await Promise.all([first, second]);

        expect(mockOrder).toEqual(['reveal', 'show', 'focus']);
        expect(mockWin.show).toHaveBeenCalledTimes(1);
        expect(mockWin.setFocus).toHaveBeenCalledTimes(1);
    });

    it('ignores a call after the handshake already finished', async () => {
        const done = system.showMainWindow();
        await tick();
        flushFrames();
        await done;

        await system.showMainWindow();

        expect(mockOrder).toEqual(['reveal', 'show', 'focus']);
        expect(mockWin.show).toHaveBeenCalledTimes(1);
    });

    it('in browser mode only reveals and never touches the window API', async () => {
        delete window.__TAURI_INTERNALS__;

        await system.showMainWindow();

        expect(mockOrder).toEqual(['reveal']);
        expect(document.body.classList.contains('app-revealed')).toBe(true);
        expect(mockGetCurrentWindow).not.toHaveBeenCalled();
        expect(mockWin.show).not.toHaveBeenCalled();
        expect(mockWin.setFocus).not.toHaveBeenCalled();
    });

    it('keeps error handling when show() fails', async () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        mockWin.show.mockRejectedValueOnce(new Error('show failed'));

        const done = system.showMainWindow();
        await tick();
        flushFrames();
        await done;

        expect(warn).toHaveBeenCalledTimes(1);
        expect(mockWin.setFocus).not.toHaveBeenCalled();
    });
});

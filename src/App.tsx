import { useState, useEffect, lazy, Suspense } from 'react';
import { Toaster, toast } from 'sonner';
import { MotionConfig } from 'motion/react';
import { ThemeProvider, useTheme } from './context/ThemeContext';
import { ConfigProvider, useConfig } from './context/ConfigContext';
import { SearchProvider } from './context/SearchContext';
import { SessionProvider, useSession } from './context/SessionContext';
import { I18nProvider, useTranslation } from './i18n/index.tsx';
import { TitleBar } from './components/layout/TitleBar';
import { Sidebar } from './components/layout/Sidebar';
import { ErrorBoundary } from './components/ErrorBoundary';
import { LoginScreen } from './components/auth/LoginScreen';
import { Logo } from './components/ui/Logo';
import { system } from './lib/system';

const SearchTab = lazy(() => import('./components/tabs/SearchTab').then((m) => ({ default: m.SearchTab })));
const AuditTab = lazy(() => import('./components/tabs/AuditTab').then((m) => ({ default: m.AuditTab })));
const SettingsTab = lazy(() => import('./components/tabs/SettingsTab').then((m) => ({ default: m.SettingsTab })));

function MainContent() {
    const [activeTab, setActiveTab] = useState('search');
    const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
    const { t } = useTranslation();

    const toggleMobileMenu = () => setIsMobileMenuOpen(!isMobileMenuOpen);
    const closeMobileMenu = () => setIsMobileMenuOpen(false);

    return (
        <>
            <TitleBar title={t('app.title')} isMobileMenuOpen={isMobileMenuOpen} toggleMobileMenu={toggleMobileMenu} />
            <div className="flex flex-1 lg:flex-row overflow-hidden relative">
                <Sidebar
                    activeTab={activeTab}
                    setActiveTab={setActiveTab}
                    isMobileMenuOpen={isMobileMenuOpen}
                    closeMobileMenu={closeMobileMenu}
                />
                <div className="flex-1 flex flex-col min-w-0 bg-background overflow-hidden relative z-0 border-t border-border">
                    <main className="flex-1 h-full overflow-auto scrollbar-hide flex flex-col">
                        <Suspense fallback={<div className="flex-1" />}>
                            {activeTab === 'search' && <SearchTab />}
                            {activeTab === 'audit' && <AuditTab />}
                            {activeTab === 'settings' && <SettingsTab />}
                        </Suspense>
                    </main>
                </div>
            </div>
        </>
    );
}

/**
 * Root content: before login the authentication screen is shown
 * (or connection settings before login), after login the main interface.
 * After a successful login the pre-auth settings mode is reset.
 */
function AppContent() {
    const { session, checking } = useSession();
    const { t } = useTranslation();
    const [preAuthSettings, setPreAuthSettings] = useState(false);

    useEffect(() => {
        if (!system.isTauri()) return;
        let active = true;
        const subscriptions: (() => void)[] = [];
        void import('@tauri-apps/api/event')
            .then(({ listen }) => {
                const subscribe = async (event: string, handler: () => void) => {
                    const unlisten = await listen(event, () => {
                        if (active) handler();
                    });
                    if (active) subscriptions.push(unlisten);
                    else unlisten();
                };
                return Promise.all([
                    subscribe('clipboard-expired', () =>
                        toast.info(t('search.clipboardClearedToast'), { id: 'copy-cleared' }),
                    ),
                    subscribe('clipboard-expiry-failed', () =>
                        toast.warning(t('search.clipboardClearFailed'), { id: 'copy-clear-failed' }),
                    ),
                ]);
            })
            .catch(() => {});
        return () => {
            active = false;
            subscriptions.forEach((unsubscribe) => unsubscribe());
        };
    }, [t]);

    useEffect(() => {
        if (session) setPreAuthSettings(false);
    }, [session]);

    if (checking) {
        return (
            <div className="fixed inset-0 bg-background flex flex-col items-center justify-center gap-4 select-none">
                <Logo size="md" />
                <span className="text-ui-xs font-black text-muted-foreground uppercase tracking-tight">
                    {t('app.loading')}
                </span>
            </div>
        );
    }

    if (!session) {
        return (
            <div className="fixed inset-0 bg-background text-foreground font-sans flex flex-col overflow-hidden select-none">
                <TitleBar
                    title={t('app.title')}
                    isMobileMenuOpen={false}
                    toggleMobileMenu={() => {}}
                    showMenu={false}
                />
                {preAuthSettings ? (
                    <div className="flex-1 flex flex-col min-h-0">
                        <SettingsTab preAuth onBackToLogin={() => setPreAuthSettings(false)} />
                    </div>
                ) : (
                    <LoginScreen onOpenSettings={() => setPreAuthSettings(true)} />
                )}
            </div>
        );
    }

    return (
        <div className="fixed inset-0 bg-background text-foreground font-sans flex flex-col overflow-hidden select-none">
            <MainContent />
        </div>
    );
}

function MainApp() {
    const { resolvedTheme } = useTheme();
    return (
        <>
            <AppContent />
            <Toaster
                position="bottom-right"
                theme={resolvedTheme}
                duration={4000}
                closeButton={false}
                richColors={true}
                visibleToasts={3}
                toastOptions={{
                    className: 'shadow-2xl rounded-lg bg-surface text-foreground text-ui-base font-bold p-4 z-[99999]',
                    style: { fontFamily: 'inherit' },
                }}
                expand={false}
            />
        </>
    );
}

/**
 * Reveals the window only after the config is loaded and the saved theme
 * has been applied, so the first paint already has the correct colors.
 * The window starts hidden; the backend has a fallback timer in case
 * this gate never runs.
 */
export function WindowRevealGate() {
    const { isLoaded } = useConfig();
    const { themeReady } = useTheme();

    useEffect(() => {
        if (!isLoaded || !themeReady) return;

        // Wait two frames so the themed DOM is committed before the reveal
        // handshake runs; showMainWindow itself is idempotent.
        let firstFrame = 0;
        let secondFrame = 0;
        firstFrame = requestAnimationFrame(() => {
            secondFrame = requestAnimationFrame(() => {
                void system.showMainWindow();
            });
        });

        return () => {
            cancelAnimationFrame(firstFrame);
            cancelAnimationFrame(secondFrame);
        };
    }, [isLoaded, themeReady]);

    return null;
}

/**
 * App wrapper: disables webview browser behaviors (it is a product,
 * not a website: Ctrl+R/F5/zoom, dragging, context menu, middle-click autoscroll).
 */
export default function App() {
    useEffect(() => {
        const handleKeyDown = (e: KeyboardEvent) => {
            const key = e.key.toLowerCase();
            if ((e.ctrlKey || e.metaKey) && ['r', 'p', 's', 'u'].includes(key)) e.preventDefault();
            if (e.key === 'F5') e.preventDefault();
            if ((e.ctrlKey || e.metaKey) && ['+', '=', '-', '0'].includes(e.key)) e.preventDefault();
        };
        const handleWheel = (e: WheelEvent) => {
            if (e.ctrlKey || e.metaKey) e.preventDefault();
        };
        const handleDragStart = (e: DragEvent) => e.preventDefault();
        const handleContextMenu = (e: MouseEvent) => e.preventDefault();
        const handleMouseDown = (e: MouseEvent) => {
            if (e.button === 1) e.preventDefault();
        };

        document.addEventListener('keydown', handleKeyDown);
        document.addEventListener('wheel', handleWheel, { passive: false });
        document.addEventListener('dragstart', handleDragStart);
        document.addEventListener('contextmenu', handleContextMenu, { capture: true });
        document.addEventListener('mousedown', handleMouseDown);

        return () => {
            document.removeEventListener('keydown', handleKeyDown);
            document.removeEventListener('wheel', handleWheel);
            document.removeEventListener('dragstart', handleDragStart);
            document.removeEventListener('contextmenu', handleContextMenu, { capture: true });
            document.removeEventListener('mousedown', handleMouseDown);
        };
    }, []);

    return (
        <ErrorBoundary>
            <I18nProvider>
                <ConfigProvider>
                    <ThemeProvider>
                        <WindowRevealGate />
                        <SessionProvider>
                            <SearchProvider>
                                <MotionConfig reducedMotion="user">
                                    <MainApp />
                                </MotionConfig>
                            </SearchProvider>
                        </SessionProvider>
                    </ThemeProvider>
                </ConfigProvider>
            </I18nProvider>
        </ErrorBoundary>
    );
}

import { Monitor, Moon, Sun } from '../ui/icons';
import { useTranslation } from '../../i18n/index.tsx';
import type { Language, Theme } from '../../types';

interface InterfaceSettingsProps {
    theme: Theme;
    language: Language;
    onTheme: (theme: Theme) => void;
    onLanguage: (language: Language) => void;
}

const THEME_OPTIONS: { value: Theme; icon: typeof Sun }[] = [
    { value: 'light', icon: Sun },
    { value: 'dark', icon: Moon },
    { value: 'system', icon: Monitor },
];

export function InterfaceSettings({ theme, language, onTheme, onLanguage }: InterfaceSettingsProps) {
    const { t } = useTranslation();

    return (
        <div className="flex flex-col gap-5 bg-surface rounded-2xl p-6">
            <div className="flex flex-col gap-3">
                <span className="text-ui-label font-black text-muted-foreground uppercase tracking-tight">
                    {t('settings.interface.themeLabel')}
                </span>
                <div
                    className="bg-input rounded-2xl p-1.5 flex w-full"
                    role="radiogroup"
                    aria-label={t('settings.interface.themeLabel')}
                >
                    {THEME_OPTIONS.map(({ value, icon: Icon }) => (
                        <button
                            key={value}
                            type="button"
                            role="radio"
                            aria-checked={theme === value}
                            onClick={() => onTheme(value)}
                            className={`flex-1 mx-0.5 flex flex-col items-center justify-center gap-1.5 py-2.5 rounded-xl text-ui-xs font-bold transition-colors outline-none ${
                                theme === value
                                    ? 'bg-primary text-primary-foreground shadow-sm'
                                    : 'text-foreground/70 hover:text-foreground hover:bg-black/5 dark:hover:bg-white/10'
                            }`}
                        >
                            <Icon size={24} />
                            <span className="uppercase tracking-tight">{t(`settings.interface.themes.${value}`)}</span>
                        </button>
                    ))}
                </div>
            </div>

            <div className="flex flex-col gap-3">
                <span className="text-ui-label font-black text-muted-foreground uppercase tracking-tight">
                    {t('settings.interface.languageLabel')}
                </span>
                <div
                    className="bg-input rounded-2xl p-1.5 flex w-full"
                    role="radiogroup"
                    aria-label={t('settings.interface.languageLabel')}
                >
                    {(['ru', 'en'] as const).map((code) => (
                        <button
                            key={code}
                            type="button"
                            role="radio"
                            aria-checked={language === code}
                            onClick={() => onLanguage(code)}
                            className={`flex-1 mx-0.5 flex items-center justify-center py-2.5 rounded-xl text-ui-base font-bold transition-colors outline-none ${
                                language === code
                                    ? 'bg-primary text-primary-foreground shadow-sm'
                                    : 'text-foreground/70 hover:text-foreground hover:bg-black/5 dark:hover:bg-white/10'
                            }`}
                        >
                            {t(`settings.interface.${code}`)}
                        </button>
                    ))}
                </div>
            </div>
        </div>
    );
}

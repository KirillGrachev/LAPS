import { ReactNode } from 'react';
import i18n from 'i18next';
import { initReactI18next, useTranslation as useI18nTranslation } from 'react-i18next';
import { isLanguage, Language } from './languages';
import { az } from './az';
import { be } from './be';
import { bg } from './bg';
import { cs } from './cs';
import { da } from './da';
import { de } from './de';
import { el } from './el';
import { en } from './en';
import { es } from './es';
import { et } from './et';
import { fi } from './fi';
import { fr } from './fr';
import { ga } from './ga';
import { hr } from './hr';
import { hu } from './hu';
import { hy } from './hy';
import { it } from './it';
import { ka } from './ka';
import { kk } from './kk';
import { ky } from './ky';
import { lt } from './lt';
import { lv } from './lv';
import { mt } from './mt';
import { nl } from './nl';
import { pl } from './pl';
import { pt } from './pt';
import { ro } from './ro';
import { ru } from './ru';
import { sk } from './sk';
import { sl } from './sl';
import { sv } from './sv';
import { tg } from './tg';
import { tk } from './tk';
import { uk } from './uk';
import { uz } from './uz';

i18n.use(initReactI18next).init({
    resources: {
        az: { translation: az },
        be: { translation: be },
        bg: { translation: bg },
        cs: { translation: cs },
        da: { translation: da },
        de: { translation: de },
        el: { translation: el },
        en: { translation: en },
        es: { translation: es },
        et: { translation: et },
        fi: { translation: fi },
        fr: { translation: fr },
        ga: { translation: ga },
        hr: { translation: hr },
        hu: { translation: hu },
        hy: { translation: hy },
        it: { translation: it },
        ka: { translation: ka },
        kk: { translation: kk },
        ky: { translation: ky },
        lt: { translation: lt },
        lv: { translation: lv },
        mt: { translation: mt },
        nl: { translation: nl },
        pl: { translation: pl },
        pt: { translation: pt },
        ro: { translation: ro },
        ru: { translation: ru },
        sk: { translation: sk },
        sl: { translation: sl },
        sv: { translation: sv },
        tg: { translation: tg },
        tk: { translation: tk },
        uk: { translation: uk },
        uz: { translation: uz },
    },
    lng: 'ru',
    fallbackLng: 'en',
    interpolation: {
        escapeValue: false,
    },
});

export type { Language };

/** i18next interpolation options ({{seconds}}, {{date}}, etc.). */
export type TranslateOptions = Record<string, unknown>;

type Join<K, P> = K extends string | number
    ? P extends string | number
        ? `${K}${'' extends P ? '' : '.'}${P}`
        : never
    : never;

type Prev = [never, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

type Leaves<T, D extends number = 10> = [D] extends [never]
    ? never
    : T extends object
      ? {
            [K in keyof T]-?: K extends string | number
                ? T[K] extends object
                    ? Join<K, Leaves<T[K], Prev[D]>>
                    : `${K}`
                : never;
        }[keyof T]
      : '';

export type TranslationKeys = Leaves<typeof en>;

export function I18nProvider({ children }: { children: ReactNode }) {
    return <>{children}</>;
}

export const t = (key: TranslationKeys | string, options?: TranslateOptions) => {
    return i18n.t(key as string, options);
};

/**
 * Applies the saved language to i18next and `<html lang>`; without this the
 * language choice survives config.json but resets on app restart. Unknown
 * codes fall back to English.
 */
export function applyLanguage(language: string): void {
    const next: Language = isLanguage(language) ? language : 'en';
    if (i18n.language !== next) {
        void i18n.changeLanguage(next);
    }
    document.documentElement.lang = next;
}

export function useTranslation() {
    const { t, i18n: i18nInstance } = useI18nTranslation();

    return {
        t: (key: TranslationKeys | string, options?: TranslateOptions) => t(key as string, options) as string,
        language: i18nInstance.language as Language,
        setLanguage: (lang: Language) => i18nInstance.changeLanguage(lang),
    };
}

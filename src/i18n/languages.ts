/** Single source of truth for the 35 supported UI languages. */
export type Language =
    | 'az'
    | 'be'
    | 'bg'
    | 'cs'
    | 'da'
    | 'de'
    | 'el'
    | 'en'
    | 'es'
    | 'et'
    | 'fi'
    | 'fr'
    | 'ga'
    | 'hr'
    | 'hu'
    | 'hy'
    | 'it'
    | 'ka'
    | 'kk'
    | 'ky'
    | 'lt'
    | 'lv'
    | 'mt'
    | 'nl'
    | 'pl'
    | 'pt'
    | 'ro'
    | 'ru'
    | 'sk'
    | 'sl'
    | 'sv'
    | 'tg'
    | 'tk'
    | 'uk'
    | 'uz';

export interface LanguageInfo {
    code: Language;
    nativeName: string;
}

export const LANGUAGES: readonly LanguageInfo[] = [
    { code: 'az', nativeName: 'Azərbaycanca' },
    { code: 'be', nativeName: 'Беларуская' },
    { code: 'bg', nativeName: 'Български' },
    { code: 'cs', nativeName: 'Čeština' },
    { code: 'da', nativeName: 'Dansk' },
    { code: 'de', nativeName: 'Deutsch' },
    { code: 'el', nativeName: 'Ελληνικά' },
    { code: 'en', nativeName: 'English' },
    { code: 'es', nativeName: 'Español' },
    { code: 'et', nativeName: 'Eesti' },
    { code: 'fi', nativeName: 'Suomi' },
    { code: 'fr', nativeName: 'Français' },
    { code: 'ga', nativeName: 'Gaeilge' },
    { code: 'hr', nativeName: 'Hrvatski' },
    { code: 'hu', nativeName: 'Magyar' },
    { code: 'hy', nativeName: 'Հայերեն' },
    { code: 'it', nativeName: 'Italiano' },
    { code: 'ka', nativeName: 'ქართული' },
    { code: 'kk', nativeName: 'Қазақша' },
    { code: 'ky', nativeName: 'Кыргызча' },
    { code: 'lt', nativeName: 'Lietuvių' },
    { code: 'lv', nativeName: 'Latviešu' },
    { code: 'mt', nativeName: 'Malti' },
    { code: 'nl', nativeName: 'Nederlands' },
    { code: 'pl', nativeName: 'Polski' },
    { code: 'pt', nativeName: 'Português' },
    { code: 'ro', nativeName: 'Română' },
    { code: 'ru', nativeName: 'Русский' },
    { code: 'sk', nativeName: 'Slovenčina' },
    { code: 'sl', nativeName: 'Slovenščina' },
    { code: 'sv', nativeName: 'Svenska' },
    { code: 'tg', nativeName: 'Тоҷикӣ' },
    { code: 'tk', nativeName: 'Türkmençe' },
    { code: 'uk', nativeName: 'Українська' },
    { code: 'uz', nativeName: 'Oʻzbekcha' },
];

export function isLanguage(value: string): value is Language {
    return LANGUAGES.some((language) => language.code === value);
}

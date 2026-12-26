/**
 * Formatting of LAPS password dates and expiration statuses.
 *
 * Backend sends time in RFC 3339 with a local offset (`2026-10-07T12:00:00+03:00`);
 * `parseISO` from date-fns reads it as-is.
 */
import { differenceInCalendarDays, format, isValid, parseISO } from 'date-fns';
import type { Locale } from 'date-fns';
import { az } from 'date-fns/locale/az';
import { be } from 'date-fns/locale/be';
import { bg } from 'date-fns/locale/bg';
import { cs } from 'date-fns/locale/cs';
import { da } from 'date-fns/locale/da';
import { de } from 'date-fns/locale/de';
import { el } from 'date-fns/locale/el';
import { enUS } from 'date-fns/locale/en-US';
import { es } from 'date-fns/locale/es';
import { et } from 'date-fns/locale/et';
import { fi } from 'date-fns/locale/fi';
import { fr } from 'date-fns/locale/fr';
import { hr } from 'date-fns/locale/hr';
import { hu } from 'date-fns/locale/hu';
import { hy } from 'date-fns/locale/hy';
import { it } from 'date-fns/locale/it';
import { ka } from 'date-fns/locale/ka';
import { kk } from 'date-fns/locale/kk';
import { lt } from 'date-fns/locale/lt';
import { lv } from 'date-fns/locale/lv';
import { mt } from 'date-fns/locale/mt';
import { nl } from 'date-fns/locale/nl';
import { pl } from 'date-fns/locale/pl';
import { pt } from 'date-fns/locale/pt';
import { ro } from 'date-fns/locale/ro';
import { ru } from 'date-fns/locale/ru';
import { sk } from 'date-fns/locale/sk';
import { sl } from 'date-fns/locale/sl';
import { sv } from 'date-fns/locale/sv';
import { uk } from 'date-fns/locale/uk';
import { uz } from 'date-fns/locale/uz';
import type { Language } from '../i18n';

/**
 * date-fns locales for the 31 languages that ship one. ga/ky/tg/tk have no
 * date-fns locale, so month/weekday labels for them go through Intl instead.
 */
const DATE_FNS_LOCALES: Partial<Record<Language, Locale>> = {
    az,
    be,
    bg,
    cs,
    da,
    de,
    el,
    en: enUS,
    es,
    et,
    fi,
    fr,
    hr,
    hu,
    hy,
    it,
    ka,
    kk,
    lt,
    lv,
    mt,
    nl,
    pl,
    pt,
    ro,
    ru,
    sk,
    sl,
    sv,
    uk,
    uz,
};

export function dateLocale(language: Language): Locale | undefined {
    return DATE_FNS_LOCALES[language];
}

const intlMonthFormatters = new Map<Language, Intl.DateTimeFormat>();
const intlWeekdayFormatters = new Map<Language, Intl.DateTimeFormat>();

function intlMonth(language: Language): Intl.DateTimeFormat {
    let formatter = intlMonthFormatters.get(language);
    if (!formatter) {
        formatter = new Intl.DateTimeFormat(language, { month: 'long', year: 'numeric' });
        intlMonthFormatters.set(language, formatter);
    }
    return formatter;
}

function intlWeekday(language: Language): Intl.DateTimeFormat {
    let formatter = intlWeekdayFormatters.get(language);
    if (!formatter) {
        formatter = new Intl.DateTimeFormat(language, { weekday: 'narrow' });
        intlWeekdayFormatters.set(language, formatter);
    }
    return formatter;
}

/** Month label with year, e.g. `October 2026`. */
export function monthLabel(language: Language, date: Date): string {
    const locale = dateLocale(language);
    if (locale) return format(date, 'LLLL yyyy', { locale });
    return intlMonth(language).format(date);
}

/** Narrow weekday label, e.g. `W` for Wednesday in en-US. */
export function weekdayLabel(language: Language, date: Date): string {
    const locale = dateLocale(language);
    if (locale) return format(date, 'EEEEE', { locale });
    return intlWeekday(language).format(date);
}

/** Absolute date/time: `07.10.2026 12:00`. Invalid input is returned as-is. */
export function formatDateTime(value: string | null | undefined, language: Language): string {
    if (!value) return '';
    try {
        const date = parseISO(value);
        if (!isValid(date)) return value;
        return format(date, 'dd.MM.yyyy HH:mm', { locale: dateLocale(language) });
    } catch {
        return value;
    }
}

/** Date/time for logs: `05.10.2026 14:03:02` - standard business format. */
export function formatLogTime(value: string, language: Language): string {
    try {
        const date = parseISO(value);
        if (!isValid(date)) return value;
        return format(date, 'dd.MM.yyyy HH:mm:ss', { locale: dateLocale(language) });
    } catch {
        return value;
    }
}

/** Password expiration status for the result card. */
export type ExpirationStatus =
    | { kind: 'notSet' }
    | { kind: 'expired'; daysAgo: number }
    | { kind: 'today' }
    | { kind: 'soon'; days: number }
    | { kind: 'future'; days: number };

export function expirationStatus(expiresAt: string | null | undefined, now = new Date()): ExpirationStatus {
    if (!expiresAt) return { kind: 'notSet' };
    try {
        const date = parseISO(expiresAt);
        if (!isValid(date)) return { kind: 'notSet' };
        if (date.getTime() <= now.getTime()) {
            return { kind: 'expired', daysAgo: Math.max(1, -differenceInCalendarDays(date, now)) };
        }
        const days = differenceInCalendarDays(date, now);
        if (days <= 0) return { kind: 'today' };
        if (days <= 3) return { kind: 'soon', days };
        return { kind: 'future', days };
    } catch {
        return { kind: 'notSet' };
    }
}

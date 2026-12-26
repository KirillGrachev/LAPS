import { describe, expect, it } from 'vitest';
import { LANGUAGES, type Language } from '../../i18n/languages';
import { dateLocale, expirationStatus, formatDateTime, formatLogTime, monthLabel, weekdayLabel } from '../format';

/** Languages without a date-fns locale; labels come from Intl. */
const INTL_ONLY: readonly Language[] = ['ga', 'ky', 'tg', 'tk'];
const SAMPLE_DATE = new Date(2026, 9, 5);

/**
 * Dates without offset are treated as local by `parseISO` — tests do not
 * depend on the machine's timezone (CI is usually UTC, a developer may be
 * in any zone). Offsets in real data come from the backend and are
 * verified by a separate test below.
 */
const NOW = new Date('2026-10-05T12:00:00');

describe('expirationStatus', () => {
    it('reports missing expiration as reset-pending', () => {
        expect(expirationStatus(null, NOW)).toEqual({ kind: 'notSet' });
    });

    it('detects expired passwords', () => {
        const status = expirationStatus('2026-10-01T12:00:00', NOW);
        expect(status.kind).toBe('expired');
    });

    it('detects same-day and soon expirations', () => {
        expect(expirationStatus('2026-10-05T18:00:00', NOW).kind).toBe('today');
        const soon = expirationStatus('2026-10-07T12:00:00', NOW);
        expect(soon).toEqual({ kind: 'soon', days: 2 });
    });

    it('reports far future as future', () => {
        expect(expirationStatus('2026-12-01T00:00:00', NOW)).toEqual({
            kind: 'future',
            days: 57,
        });
    });
});

describe('formatDateTime', () => {
    it('formats a local ISO string', () => {
        expect(formatDateTime('2026-10-07T12:00:00', 'ru')).toBe('07.10.2026 12:00');
    });

    it('converts a UTC instant to local time', () => {
        const local = new Date(2026, 9, 7, 12, 0, 0);
        const formatted = formatDateTime(local.toISOString(), 'ru');
        expect(formatted).toBe('07.10.2026 12:00');
    });

    it('passes broken values through', () => {
        expect(formatDateTime('мусор', 'ru')).toBe('мусор');
        expect(formatDateTime(null, 'ru')).toBe('');
    });
});

describe('formatLogTime', () => {
    it('uses full-year business format', () => {
        const local = new Date(2026, 9, 5, 14, 0, 43);
        expect(formatLogTime(local.toISOString(), 'ru')).toBe('05.10.2026 14:00:43');
    });

    it('passes broken values through', () => {
        expect(formatLogTime('не дата', 'ru')).toBe('не дата');
    });
});

describe('dateLocale', () => {
    it('resolves a date-fns locale for the 31 covered languages', () => {
        for (const { code } of LANGUAGES) {
            if (INTL_ONLY.includes(code)) continue;
            expect(dateLocale(code), code).toBeDefined();
        }
    });

    it('returns undefined for ga/ky/tg/tk so labels fall back to Intl', () => {
        for (const code of INTL_ONLY) {
            expect(dateLocale(code), code).toBeUndefined();
        }
    });
});

describe('monthLabel', () => {
    it('produces a localized month with year for every language', () => {
        for (const { code } of LANGUAGES) {
            const label = monthLabel(code, SAMPLE_DATE);
            expect(label, code).toBeTruthy();
            expect(label, code).toContain('2026');
        }
    });

    it('does not silently fall back to English for Intl-only languages', () => {
        const english = monthLabel('en', SAMPLE_DATE);
        for (const code of INTL_ONLY) {
            expect(monthLabel(code, SAMPLE_DATE), code).not.toBe(english);
        }
    });

    it('localizes month names for date-fns languages', () => {
        // date-fns emits standalone month names in lowercase for ru; the picker
        // header applies CSS `uppercase`, so the source casing is preserved.
        expect(monthLabel('de', SAMPLE_DATE)).not.toBe(monthLabel('en', SAMPLE_DATE));
        expect(monthLabel('ru', SAMPLE_DATE)).toBe('октябрь 2026');
    });
});

describe('weekdayLabel', () => {
    it('produces a narrow label for every day of the sample week', () => {
        for (const { code } of LANGUAGES) {
            const labels = Array.from({ length: 7 }, (_, i) => weekdayLabel(code, new Date(2026, 9, 5 + i)));
            for (const label of labels) {
                expect(label).toBeTruthy();
            }
        }
    });

    it('differs from English narrow labels for at least one Intl-only language', () => {
        const englishLabels = Array.from({ length: 7 }, (_, i) => weekdayLabel('en', new Date(2026, 9, 5 + i)));
        for (const code of INTL_ONLY) {
            const labels = Array.from({ length: 7 }, (_, i) => weekdayLabel(code, new Date(2026, 9, 5 + i)));
            expect(
                labels.some((label, i) => label !== englishLabels[i]),
                code,
            ).toBe(true);
        }
    });
});

describe('numeric formats stay locale-independent', () => {
    it('keeps dd.MM.yyyy HH:mm regardless of language', () => {
        for (const code of ['ru', 'en', 'ga', 'tk'] as Language[]) {
            expect(formatDateTime('2026-10-07T12:00:00', code)).toBe('07.10.2026 12:00');
        }
    });
});

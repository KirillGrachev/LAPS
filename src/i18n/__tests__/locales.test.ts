import { describe, expect, it } from 'vitest';
import { LANGUAGES, type Language } from '../languages';
import { az } from '../az';
import { be } from '../be';
import { bg } from '../bg';
import { cs } from '../cs';
import { da } from '../da';
import { de } from '../de';
import { el } from '../el';
import { en } from '../en';
import { es } from '../es';
import { et } from '../et';
import { fi } from '../fi';
import { fr } from '../fr';
import { ga } from '../ga';
import { hr } from '../hr';
import { hu } from '../hu';
import { hy } from '../hy';
import { it as itLocale } from '../it';
import { ka } from '../ka';
import { kk } from '../kk';
import { ky } from '../ky';
import { lt } from '../lt';
import { lv } from '../lv';
import { mt } from '../mt';
import { nl } from '../nl';
import { pl } from '../pl';
import { pt } from '../pt';
import { ro } from '../ro';
import { ru } from '../ru';
import { sk } from '../sk';
import { sl } from '../sl';
import { sv } from '../sv';
import { tg } from '../tg';
import { tk } from '../tk';
import { uk } from '../uk';
import { uz } from '../uz';

const locales: Record<Language, unknown> = {
    az,
    be,
    bg,
    cs,
    da,
    de,
    el,
    en,
    es,
    et,
    fi,
    fr,
    ga,
    hr,
    hu,
    hy,
    it: itLocale,
    ka,
    kk,
    ky,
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
    tg,
    tk,
    uk,
    uz,
};

/**
 * Locale completeness: every locale key set must match `en`, otherwise the
 * UI silently falls back to the fallback language.
 */
function keyPaths(value: unknown, prefix = ''): string[] {
    if (value === null || typeof value !== 'object') return [prefix];
    return Object.entries(value as Record<string, unknown>).flatMap(([key, child]) =>
        keyPaths(child, prefix ? `${prefix}.${key}` : key),
    );
}

/** Collects dotted paths of all string leaves with their values. */
function collectStrings(value: unknown, path: string[], out: Map<string, string>): void {
    if (typeof value === 'string') {
        out.set(path.join('.'), value);
        return;
    }
    if (value === null || typeof value !== 'object') return;
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
        collectStrings(child, [...path, key], out);
    }
}

/** i18next interpolation tokens and HTML tags that must survive translation. */
function markupTokens(text: string): string[] {
    return [...(text.match(/\{\{[^{}]*\}\}/g) ?? []).sort(), ...(text.match(/<[^<>]+>/g) ?? []).sort()];
}

describe('i18n locales', () => {
    const enKeys = keyPaths(en).sort();

    it('exposes the same keys as en', () => {
        for (const { code } of LANGUAGES) {
            expect(keyPaths(locales[code]).sort(), `${code}: key mismatch`).toEqual(enKeys);
        }
    });

    it('has no empty translations', () => {
        for (const { code } of LANGUAGES) {
            const tree = locales[code] as Record<string, unknown>;
            const empty = keyPaths(tree).filter((path) => {
                let node: unknown = tree;
                for (const part of path.split('.')) {
                    node = (node as Record<string, unknown>)[part];
                }
                return typeof node === 'string' && node.trim() === '';
            });
            expect(empty, `${code}: empty keys`).toEqual([]);
        }
    });

    it('keeps placeholders and HTML identical to en', () => {
        const enStrings = new Map<string, string>();
        collectStrings(en, [], enStrings);
        for (const { code } of LANGUAGES) {
            const localeStrings = new Map<string, string>();
            collectStrings(locales[code], [], localeStrings);
            for (const [path, text] of enStrings) {
                const translated = localeStrings.get(path);
                if (typeof translated !== 'string') {
                    throw new Error(`${code}: missing ${path}`);
                }
                expect(markupTokens(translated), `${code}: ${path} markup mismatch`).toEqual(markupTokens(text));
            }
        }
    });
});

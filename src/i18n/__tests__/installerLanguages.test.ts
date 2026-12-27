import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { LANGUAGES } from '../languages';

const root = process.cwd();

const installerLocales = [
    'az-AZ',
    'be-BY',
    'bg-BG',
    'cs-CZ',
    'da-DK',
    'de-DE',
    'el-GR',
    'en-US',
    'es-ES',
    'et-EE',
    'fi-FI',
    'fr-FR',
    'ga-IE',
    'hr-HR',
    'hu-HU',
    'hy-AM',
    'it-IT',
    'ka-GE',
    'kk-KZ',
    'ky-KG',
    'lt-LT',
    'lv-LV',
    'mt-MT',
    'nl-NL',
    'pl-PL',
    'pt-PT',
    'ro-RO',
    'ru-RU',
    'sk-SK',
    'sl-SI',
    'sv-SE',
    'tg-TJ',
    'tk-TM',
    'uk-UA',
    'uz-UZ',
];

const nsisNames = [
    'Azerbaijani',
    'Belarusian',
    'Bulgarian',
    'Czech',
    'Danish',
    'German',
    'Greek',
    'English',
    'Spanish',
    'Estonian',
    'Finnish',
    'French',
    'Irish',
    'Croatian',
    'Hungarian',
    'Armenian',
    'Italian',
    'Georgian',
    'Kazakh',
    'Kyrgyz',
    'Lithuanian',
    'Latvian',
    'Maltese',
    'Dutch',
    'Polish',
    'Portuguese',
    'Romanian',
    'Russian',
    'Slovak',
    'Slovenian',
    'Swedish',
    'Tajik',
    'Turkmen',
    'Ukrainian',
    'Uzbek',
];

function readFiles(directory: string, extension: string): string[] {
    return readdirSync(directory)
        .filter((name) => name.endsWith(extension))
        .map((name) => join(directory, name));
}

describe('installer language coverage', () => {
    it('covers all 35 application languages in the MSI and NSIS targets', () => {
        const config = JSON.parse(
            readFileSync(join(root, 'src-tauri', 'tauri.conf.json'), 'utf8').replace(/^\uFEFF/, ''),
        ) as {
            bundle: {
                windows: {
                    wix: { language: string[] };
                    nsis: { languages: string[] };
                };
            };
        };

        const tauriWix = config.bundle.windows.wix.language;
        const tauriNsis = config.bundle.windows.nsis.languages;
        const customWix = readFiles(join(root, 'src-tauri', 'installer', 'wixui'), '.wxl').map((file) =>
            file
                .split(/[\\/]/)
                .pop()!
                .replace(/\.wxl$/, ''),
        );
        const customNsis = readFiles(join(root, 'src-tauri', 'installer', 'nsis', 'nlf'), '.nlf').map((file) =>
            file
                .split(/[\\/]/)
                .pop()!
                .replace(/\.nlf$/, ''),
        );

        expect(LANGUAGES).toHaveLength(35);
        expect(tauriWix).toHaveLength(24);
        expect(customWix).toHaveLength(11);
        expect(new Set([...tauriWix, ...customWix])).toEqual(new Set(installerLocales));

        expect(tauriNsis).toHaveLength(29);
        expect(customNsis).toHaveLength(6);
        expect(new Set([...tauriNsis, ...customNsis])).toEqual(new Set(nsisNames));
    });

    it('ships complete MUI strings for every custom NSIS language', () => {
        const standardFiles = readFiles(join(root, 'src-tauri', 'installer', 'nsis', 'mui'), '.nsh');

        expect(standardFiles).toHaveLength(6);
        for (const file of standardFiles) {
            const source = readFileSync(file, 'utf8');
            expect(source.match(/\$\{LangFileString\}/g)).toHaveLength(64);
            expect(source).toContain('!insertmacro LANGFILE');
            expect(source).not.toContain('LANG_ENGLISH');
        }
    });

    it('ships Tauri message strings for all 24 non-stock NSIS languages, including Polish', () => {
        const tauriFiles = readFiles(join(root, 'src-tauri', 'installer', 'nsis', 'tauri'), '.nsh');

        expect(tauriFiles).toHaveLength(24);
        for (const file of tauriFiles) {
            const source = readFileSync(file, 'utf8');
            expect(source.match(/LangString \w+ \$\{LANG_/g)).toHaveLength(28);
            expect(source.match(/\$\{LANG_/g)).toHaveLength(28);
        }
    });

    it('escapes every raw double quote inside NSIS string literals', () => {
        const directories = [
            join(root, 'src-tauri', 'installer', 'nsis', 'tauri'),
            join(root, 'src-tauri', 'installer', 'nsis', 'mui'),
            join(root, 'src-tauri', 'installer', 'nsis', 'mui-overrides'),
        ];

        const declaration = /^\s*(?:LangString\s+\w+\s+\$\{LANG_[A-Za-z0-9_]+\}|\$\{LangFileString\}\s+\w+)\s+/;
        const offenders: string[] = [];

        for (const directory of directories) {
            for (const file of readFiles(directory, '.nsh')) {
                const lines = readFileSync(file, 'utf8').split(/\r?\n/);

                lines.forEach((line, index) => {
                    const match = declaration.exec(line);
                    if (!match) {
                        return;
                    }

                    const literal = line.slice(match[0].length);
                    if (!literal.startsWith('"')) {
                        return;
                    }

                    // Locate the first unescaped closing quote; `$\"` is an escaped
                    // internal quote and must not terminate the literal.
                    let closing = -1;
                    for (let i = 1; i < literal.length; i += 1) {
                        if (literal[i] !== '"') {
                            continue;
                        }
                        if (literal.slice(i - 2, i) === '$\\') {
                            continue;
                        }
                        closing = i;
                        break;
                    }

                    if (closing === -1) {
                        offenders.push(`${file}:${index + 1}: ${line.trim()}`);
                        return;
                    }

                    // Everything after the closing quote must be whitespace and/or
                    // an NSIS comment introduced by `#` or `;`.
                    const trailing = literal.slice(closing + 1);
                    if (/^\s*(?:[#;].*)?$/.test(trailing)) {
                        return;
                    }

                    offenders.push(`${file}:${index + 1}: ${line.trim()}`);
                });
            }
        }

        expect(offenders).toEqual([]);
    });

    it('ships MUI overrides with the missing MULTIUSER strings', () => {
        const overrideFiles = readFiles(join(root, 'src-tauri', 'installer', 'nsis', 'mui-overrides'), '.nsh');

        expect(overrideFiles).toHaveLength(12);
        for (const file of overrideFiles) {
            const source = readFileSync(file, 'utf8');
            expect(source.match(/\$\{LangFileString\}\s+MULTIUSER_/g)).toHaveLength(5);
        }
    });

    it('ships full WiX UI strings for the custom MSI locales', () => {
        const wxlFiles = readFiles(join(root, 'src-tauri', 'installer', 'wixui'), '.wxl');

        for (const file of wxlFiles) {
            const source = readFileSync(file, 'utf8');
            const idCount = source.match(/<String\s+Id=/g)?.length ?? 0;
            if (file.endsWith('kk-KZ.wxl')) {
                // Kazakh uses WiX's built-in WixUI localization.
                expect(idCount).toBeGreaterThan(0);
            } else {
                expect(idCount).toBeGreaterThan(500);
            }
        }
    });
});

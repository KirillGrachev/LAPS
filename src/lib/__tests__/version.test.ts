import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * Product version is a single invariant across package.json, Cargo.toml and tauri.conf.json.
 * This test catches a forgotten bump before release.
 */
function readVersion(path: string, pattern: RegExp): string {
    const content = readFileSync(resolve(process.cwd(), path), 'utf8');
    const match = content.match(pattern);
    if (!match?.[1]) throw new Error(`version not found in ${path}`);
    return match[1];
}

describe('product version', () => {
    it('is identical in package.json, Cargo.toml and tauri.conf.json', () => {
        const packageVersion = JSON.parse(readFileSync(resolve(process.cwd(), 'package.json'), 'utf8'))
            .version as string;
        const cargoVersion = readVersion('src-tauri/Cargo.toml', /^version\s*=\s*"([^"]+)"/m);
        const tauriVersion = JSON.parse(readFileSync(resolve(process.cwd(), 'src-tauri/tauri.conf.json'), 'utf8'))
            .version as string;

        expect(new Set([packageVersion, cargoVersion, tauriVersion]).size).toBe(1);
    });

    it('references existing branded installer assets', () => {
        const config = JSON.parse(readFileSync(resolve(process.cwd(), 'src-tauri/tauri.conf.json'), 'utf8'));
        const nsis = config.bundle.windows.nsis;
        const wix = config.bundle.windows.wix;

        expect(nsis.uninstallerIcon).toBe('installer/uninstaller.ico');
        expect(wix.bannerPath).toBe('installer/wix-banner.bmp');
        expect(wix.dialogImagePath).toBe('installer/wix-dialog.bmp');

        for (const path of [
            nsis.headerImage,
            nsis.uninstallerHeaderImage,
            nsis.sidebarImage,
            nsis.uninstallerIcon,
            wix.bannerPath,
            wix.dialogImagePath,
        ]) {
            expect(existsSync(resolve(process.cwd(), 'src-tauri', path)), path).toBe(true);
        }
    });
});

/**
 * Version consistency gate for the release pipeline.
 *
 * The product version must be identical in package.json, src-tauri/Cargo.toml
 * and src-tauri/tauri.conf.json, including their lockfile package entries. The Vitest suite checks the same invariant for
 * pull requests; this script keeps the release job independent of npm install.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

function readVersion(path, pattern) {
    const content = readFileSync(resolve(process.cwd(), path), 'utf8');
    const match = content.match(pattern);
    if (!match?.[1]) {
        throw new Error(`version not found in ${path}`);
    }
    return match[1];
}

const packageVersion = JSON.parse(readFileSync(resolve(process.cwd(), 'package.json'), 'utf8')).version;
const cargoVersion = readVersion('src-tauri/Cargo.toml', /^version\s*=\s*"([^"\r\n]+)"/m);
const tauriVersion = JSON.parse(readFileSync(resolve(process.cwd(), 'src-tauri/tauri.conf.json'), 'utf8')).version;
const npmLock = JSON.parse(readFileSync(resolve(process.cwd(), 'package-lock.json'), 'utf8'));
const cargoLock = readFileSync(resolve(process.cwd(), 'src-tauri/Cargo.lock'), 'utf8');
const cargoEntries = cargoLock.split(/^\[\[package\]\]\s*$/m).filter((entry) => /^name\s*=\s*"kmaruda-laps"\s*$/m.test(entry));
if (cargoEntries.length !== 1) throw new Error('expected exactly one kmaruda-laps entry in Cargo.lock');
const cargoLockVersion = cargoEntries[0].match(/^version\s*=\s*"([^"\r\n]+)"/m)?.[1];
const versions = {
    'package.json': packageVersion,
    'Cargo.toml': cargoVersion,
    'tauri.conf.json': tauriVersion,
    'package-lock.json': npmLock.version,
    'package-lock.json root package': npmLock.packages?.['']?.version,
    'Cargo.lock': cargoLockVersion,
};
if (!/^\d+\.\d+\.\d+$/.test(packageVersion ?? '') || Object.values(versions).some((version) => version !== packageVersion)) {
    throw new Error(`version mismatch or invalid stable version: ${JSON.stringify(versions)}`);
}
console.log(`version ${packageVersion}`);

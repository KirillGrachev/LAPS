import test from 'node:test';
import assert from 'node:assert/strict';
import { assertStage, assertLanguageSources, namesForVersion, msiLanguages, nsisLanguages } from './verify-release-assets.mjs';
const version = '2.6.2', n = namesForVersion(version);
const fakeHash = (i) => i.toString(16).padStart(64, '0');
function fixture() {
    const names = [...Object.keys(n.msi), n.setup, n.portable, n.sbom, n.checksums, n.symbols];
    const files = names.map((name, i) => ({ name, size: i + 1, sha256: fakeHash(i + 1) }));
    files.find((f) => f.name === n.unified).sha256 = files.find((f) => f.name === n.en).sha256;
    const checksums = files.filter((f) => f.name !== n.checksums).map((f) => f.sha256 + '  ' + f.name).join('\n');
    const metadata = files.filter((f) => f.name in n.msi || f.name === n.setup || f.name === n.portable).map((f) => ({
        name: f.name, sha256: f.sha256, version, signature: 'NotSigned', language: n.msi[f.name],
        ...(f.name === n.portable ? { innerSha256: fakeHash(99), pristineSha256: fakeHash(99) } : {}),
    }));
    const uploaded = files.map((f) => ({ name: f.name, size: f.size, digest: 'sha256:' + f.sha256, state: 'uploaded' }));
    return { files, checksums, metadata, uploaded };
}
function run(f) { assertStage(version, f.files, f.checksums, f.metadata, f.uploaded); }
test('exact 35 locales, unified, NSIS, pristine portable, SBOM, required symbols and remote assets pass', () => {
    assert.equal(Object.keys(msiLanguages).length, 35);
    assert.equal(nsisLanguages.length, 35);
    run(fixture());
    const f = fixture();
    f.files = f.files.filter((x) => x.name !== n.symbols);
    f.uploaded = f.uploaded.filter((x) => x.name !== n.symbols);
    f.checksums = f.checksums.split('\n').filter((x) => !x.endsWith(n.symbols)).join('\n');
    assert.throws(() => run(f), /release assets/);
});
test('exact stage detects renamed/duplicate/missing files and checksums', () => {
    for (const mutate of [
        (f) => { f.files[0].name = 'incorrect.msi'; },
        (f) => { f.files[0].name = f.files[1].name; },
        (f) => { f.files.pop(); },
        (f) => { f.checksums += '\n' + f.checksums.split('\n')[0]; },
        (f) => { f.checksums = f.checksums.replace(fakeHash(1), fakeHash(900)); },
    ]) { const f = fixture(); mutate(f); assert.throws(() => run(f)); }
});
test('unified MSI, LCID, version, signature and pristine portable fail closed', () => {
    const f = fixture();
    const unified = f.files.find((x) => x.name === n.unified);
    f.checksums = f.checksums.replace(unified.sha256 + '  ' + unified.name, fakeHash(900) + '  ' + unified.name);
    unified.sha256 = fakeHash(900);
    assert.throws(() => run(f), /unified/);
    for (const mutate of [
        (g) => { g.metadata[0].version = '2.6.0'; },
        (g) => { g.metadata[0].language = 1033; },
        (g) => { g.metadata[0].signature = 'HashMismatch'; },
        (g) => { g.metadata[0].sha256 = fakeHash(777); },
        (g) => { g.metadata.find((x) => x.name === n.portable).innerSha256 = fakeHash(100); },
    ]) { const g = fixture(); mutate(g); assert.throws(() => run(g)); }
});
test('exact server metadata missing digest, renamed, wrong byte size, state, duplicate or wrong digest', () => {
    for (const mutate of [
        (f) => { delete f.uploaded[0].digest; },
        (f) => { f.uploaded[0].size++; },
        (f) => { f.uploaded[0].state = 'new'; },
        (f) => { f.uploaded[0].name = 'other'; },
        (f) => { f.uploaded[0].name = f.uploaded[1].name; },
        (f) => { f.uploaded[0].digest = 'sha256:' + fakeHash(999); },
    ]) { const f = fixture(); mutate(f); assert.throws(() => run(f)); }
});
test('stock language config and patched 35 NSIS directives are exact; fallback warnings fail', () => {
    const config = { bundle: { windows: { wix: { language: Object.keys(msiLanguages).slice(0, 24) },
        nsis: { languages: nsisLanguages.slice(0, 29) } } } };
    const source = nsisLanguages.map((x) => '!insertmacro MUI_LANGUAGE "' + x + '"\n!include "C:\\temp\\' + x + '.nsh"').join('\n');
    assertLanguageSources(config, source, '');
    assert.throws(() => assertLanguageSources(config, source.replace('Turkmen', 'English'), ''));
    assert.throws(() => assertLanguageSources(config, source, 'warning 6040'));
    assert.throws(() => assertLanguageSources(config, source, 'is missing, using fallback'));
    assert.throws(() => assertLanguageSources(config, source, 'warning 6030: LangString set multiple times for 1059'));
    assert.throws(() => assertLanguageSources(config, source + '\n!include "English.nsh"', ''));
    assert.throws(() => assertLanguageSources(config, source.replace('Turkmen.nsh', 'French.nsh'), ''));
});

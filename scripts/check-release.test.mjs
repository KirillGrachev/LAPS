import test from 'node:test';
import assert from 'node:assert/strict';
import { assertTag, assertMain, assertWorkflow, assertNewRelease } from './check-release.mjs';

const sha = 'a'.repeat(40);
const tag = 'refs/tags/v2.6.1';
const env = { GITHUB_REF: tag, GITHUB_REF_NAME: 'v2.6.1', GITHUB_SHA: sha };
const refs = { 'refs/heads/main': sha, [tag]: sha };
const run = { id: 1, head_sha: sha, head_branch: 'main', event: 'push', status: 'completed', conclusion: 'success' };
const job = (name) => ({ name, status: 'completed', conclusion: 'success' });
const codeqlJobs = [job('Analyze javascript-typescript'), job('Analyze actions')];

test('requires exact stable tag, checkout, event and current main', () => {
    assertTag(env, '2.6.1', sha, refs);
    assertTag(env, '2.6.1', sha, { ...refs, [tag]: 'b'.repeat(40), [`${tag}^{}`]: sha });
    assert.throws(() => assertTag({ ...env, GITHUB_REF: 'refs/heads/main' }, '2.6.1', sha, refs));
    assert.throws(() => assertTag(env, '2.6.2', sha, refs));
    assert.throws(() => assertTag(env, '2.6.1', 'b'.repeat(40), refs));
    assert.throws(() => assertTag(env, '2.6.1', sha, { ...refs, 'refs/heads/main': 'b'.repeat(40) }));
    assert.throws(() => assertTag(env, '2.6.1', sha, { ...refs, [`${tag}^{}`]: 'b'.repeat(40) }));
});

test('requires latest exact main push workflow and every expected matrix job', () => {
    assert.equal(assertWorkflow('codeql.yml', sha, [run], codeqlJobs), run);
    for (const change of [{ event: 'pull_request' }, { head_branch: 'branch' }, { head_sha: 'b'.repeat(40) }, { conclusion: 'failure' }, { status: 'in_progress' }]) {
        assert.throws(() => assertWorkflow('codeql.yml', sha, [{ ...run, ...change }], codeqlJobs));
    }
    assert.throws(() => assertWorkflow('codeql.yml', sha, [run, { ...run, id: 2, conclusion: 'failure' }], codeqlJobs));
    assert.throws(() => assertWorkflow('codeql.yml', sha, [run], []));
    assert.throws(() => assertWorkflow('codeql.yml', sha, [run], codeqlJobs.slice(0, 1)));
    assert.throws(() => assertWorkflow('codeql.yml', sha, [run], [...codeqlJobs, { ...job('other'), conclusion: 'skipped' }]));
    assert.throws(() => assertWorkflow('osv-scanner.yml', sha, [run], []));
});

test('rejects existing release even when draft or on a later page', () => {
    assertNewRelease('v2.6.1', [[{ tag_name: 'v2.6.0' }], []]);
    assert.throws(() => assertNewRelease('v2.6.1', [[], [{ tag_name: 'v2.6.1', draft: true }]]));
    assert.throws(() => assertNewRelease('v2.6.1', [[{ tag_name: 'v2.6.1', draft: false }]]));
    assert.throws(() => assertNewRelease('v2.6.1', []));
    assert.throws(() => assertNewRelease('v2.6.1', [{}]));
});

test('requires exact main dry run and its actual packaging job', () => {
    const mainEnv = { GITHUB_REF: 'refs/heads/main', GITHUB_REF_NAME: 'main', GITHUB_SHA: sha, GITHUB_EVENT_NAME: 'workflow_dispatch' };
    assertMain(mainEnv, sha, refs);
    for (const input of [{ GITHUB_REF: tag }, { GITHUB_SHA: 'b'.repeat(40) }, { GITHUB_EVENT_NAME: 'push' }]) {
        assert.throws(() => assertMain({ ...mainEnv, ...input }, sha, refs));
    }
    assert.throws(() => assertMain(mainEnv, sha, { 'refs/heads/main': 'b'.repeat(40) }));
    const dryRun = { ...run, event: 'workflow_dispatch' };
    const jobs = [job('Verify exact main'), job('Verify Windows release assets')];
    assert.equal(assertWorkflow('release-dry-run.yml', sha, [dryRun], jobs), dryRun);
    assert.throws(() => assertWorkflow('release-dry-run.yml', sha, [run], jobs));
    assert.throws(() => assertWorkflow('release-dry-run.yml', sha, [dryRun], jobs.slice(0, 1)));
});

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const workflows = {
    'ci.yml': [
        'Policy (no PowerShell)',
        'Frontend (lint, typecheck, tests, build)',
        'Rust backend (Linux)',
        'Rust backend (Windows)',
        'E2E (browser mock flow)',
        'RustSec audit',
    ],
    'osv-scanner.yml': [],
    'codeql.yml': ['Analyze javascript-typescript', 'Analyze actions'],
    'release-dry-run.yml': ['Verify exact main', 'Verify Windows release assets'],
};

export function assertTag(env, version, head, refs) {
    if (!/^\d+\.\d+\.\d+$/.test(version) || env.GITHUB_REF !== `refs/tags/v${version}` || env.GITHUB_REF_NAME !== `v${version}`) {
        throw new Error('release must use the exact stable version tag');
    }
    if (!/^[a-f0-9]{40}$/.test(head) || head !== env.GITHUB_SHA) throw new Error('checkout SHA differs from event SHA');
    const tag = env.GITHUB_REF;
    if (refs['refs/heads/main'] !== head || (refs[`${tag}^{}`] ?? refs[tag]) !== head) {
        throw new Error('tag, checkout and current main must resolve to the same commit');
    }
}

export function assertMain(env, head, refs) {
    if (env.GITHUB_REF !== 'refs/heads/main' || env.GITHUB_REF_NAME !== 'main' || env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
        !/^[a-f0-9]{40}$/.test(head) || env.GITHUB_SHA !== head || refs['refs/heads/main'] !== head) {
        throw new Error('release dry run must use the exact current main commit');
    }
}

export function assertWorkflow(workflow, sha, runs, jobs) {
    const event = workflow === 'release-dry-run.yml' ? 'workflow_dispatch' : 'push';
    const matching = runs.filter((run) => run.head_sha === sha && run.head_branch === 'main' && run.event === event);
    const latest = matching.sort((a, b) => b.id - a.id)[0];
    if (!latest || latest.status !== 'completed' || latest.conclusion !== 'success') {
        throw new Error(`${workflow}: latest exact-main push run is missing or not successful`);
    }
    if (jobs !== undefined) {
        if (!jobs.length || jobs.some((job) => job.status !== 'completed' || job.conclusion !== 'success')) {
            throw new Error(`${workflow}: at least one exact-run job is missing or unsuccessful`);
        }
        for (const name of workflows[workflow]) {
            if (!jobs.some((job) => job.name === name)) throw new Error(`${workflow}: missing job ${name}`);
        }
    }
    return latest;
}

export function assertNewRelease(tag, pages) {
    if (!Array.isArray(pages) || pages.length === 0 || pages.some((page) => !Array.isArray(page))) {
        throw new Error('invalid release listing');
    }
    if (pages.flat().some((release) => release.tag_name === tag)) throw new Error('release already exists; refusing to overwrite');
}

function runFile(command, args) {
    return execFileSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 8 * 1024 * 1024 }).trim();
}

function main() {
    const env = process.env;
    const repo = env.GITHUB_REPOSITORY ?? '';
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) throw new Error('missing or invalid GitHub repository');
    const version = JSON.parse(readFileSync('package.json', 'utf8')).version;
    const head = runFile('git', ['rev-parse', 'HEAD']);
    const tag = `refs/tags/v${version}`;
    const refs = Object.fromEntries(runFile('git', ['ls-remote', 'origin', 'refs/heads/main', tag, `${tag}^{}`]).split(/\r?\n/).filter(Boolean).map((line) => {
        const [sha, ref] = line.split('\t');
        return [ref, sha];
    }));
    const dryRun = process.argv.includes('--dry-run');
    if (dryRun) assertMain(env, head, refs);
    else assertTag(env, version, head, refs);
    const api = (path, paginate = false) => JSON.parse(runFile('gh', ['api', ...(paginate ? ['--paginate', '--slurp'] : []), `repos/${repo}/${path}`]));
    for (const workflow of Object.keys(workflows)) {
        if (dryRun && workflow === 'release-dry-run.yml') continue;
        const event = workflow === 'release-dry-run.yml' ? 'workflow_dispatch' : 'push';
        const runs = api(`actions/workflows/${workflow}/runs?head_sha=${head}&branch=main&event=${event}&per_page=100`).workflow_runs;
        const latest = assertWorkflow(workflow, head, runs);
        // Request the latest attempt explicitly, not the jobs of an older rerun.
        const pages = api(`actions/runs/${latest.id}/attempts/${latest.run_attempt}/jobs?per_page=100`, true);
        assertWorkflow(workflow, head, runs, pages.flatMap((page) => page.jobs));
        console.log(`${workflow}: verified run ${latest.id}, attempt ${latest.run_attempt}, ${head}`);
    }
    if (process.argv.includes('--require-new-release')) {
        assertNewRelease(`v${version}`, api('releases?per_page=100', true));
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();

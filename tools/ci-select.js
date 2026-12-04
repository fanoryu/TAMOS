#!/usr/bin/env node
'use strict';
/*
 * ci-select.js — decides whether the database suite (Backend › backend-db) must run for a change set.
 * ----------------------------------------------------------------------------------------------
 * DENY BY DEFAULT. The suite is skipped only when EVERY changed file is in a verified skip-safe class and
 * none of them is a backend dependency. Anything unknown, any read failure, an empty or unreadable diff,
 * a missing base, or any doubt => RUN. The selector never weakens what runs on a change it cannot classify.
 *
 * Backend dependencies (always RUN):
 *   - server/**, backend.yml (and any workflow whose text names server/, PHP, MariaDB/MySQL, the backend or
 *     this selector, or that is deleted/unreadable), this selector, the boundary tool and the shared header contract;
 *   - every repository path the backend names: server/** and backend.yml are scanned on every run for
 *     repo-relative paths (js/…, tools/…, css/…, dist/…, docs/…), so a test that reads a front-end file
 *     (e.g. js/domain/payroll-lifecycle-aggregate.js, js/core/authz.js) makes that file a dependency
 *     automatically — the list cannot drift from the code;
 *   - shared contracts mirrored by the server: js/domain/**, js/core/authz.js, js/core/workspace.js,
 *     js/core/*-api.js (the API client), tools/authz-action-oracle.js;
 *   - every other path not matched by a skip-safe class below (tools/deployment, tools/dev, tools/fixtures,
 *     .gitattributes, package files, …).
 *
 * Skip-safe classes (the server neither reads nor executes them; checked against the scan above):
 *   Markdown outside server/; css/; assets/; vendor/; dist/; index.html and the frozen single-file HTML;
 *   js/** (other than the contracts above); tools/browser-qa/; tools/security/; front-end-only tools
 *   (verify-*-runtime.js, verify-build.js, build-package.js, build-single-file.js, verify-doc-status.js,
 *   release-publish.js, module-order.js, app-version.js, serve-*.js, session-shell-chrome.js,
 *   integration-surface-manifest.js, test-enterprise-session.js, ux-money-oracle.js, hostinger-htaccess.js,
 *   install-hooks.js, check-commit-attribution.js); .github/ISSUE_TEMPLATE/, .github/*.md, .github/dependabot.yml;
 *   LICENSE.
 *
 * Usage:
 *   node tools/ci-select.js --base <sha> --head <sha>     pull_request: diff merge-base...head
 *   node tools/ci-select.js --push --base <before> --head <after>   push: diff before..after, then the duplicate-run check
 *   node tools/ci-select.js --files a b c                 classify an explicit list (tests, review)
 *   node tools/ci-select.js --selftest                    run the built-in cases (fails loudly)
 * Writes run=true|false and reason=… to $GITHUB_OUTPUT when set, and a summary to $GITHUB_STEP_SUMMARY.
 */
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');

const ALWAYS_RUN = [
  /^server\//,
  /^\.github\/workflows\/backend\.yml$/,
  /^tools\/ci-select\.js$/,
  /^tools\/verify-backend-boundary\.js$/,
  /^tools\/package-headers\.js$/,
  /^tools\/authz-action-oracle\.js$/,
  /^js\/domain\//,
  /^js\/core\/authz\.js$/,
  /^js\/core\/workspace\.js$/,
  /^js\/core\/[a-z-]+-api\.js$/,
];

const SKIP_SAFE = [
  [/^(?!server\/)[^/].*\.md$/, 'documentation (Markdown outside server/)'],
  [/^css\/[a-z0-9-]+\.css$/, 'stylesheet'],
  [/^assets\/(fonts|branding|screenshots|social)\/[^/]+$/, 'static asset'],
  [/^vendor\/sheetjs\/[^/]+$/, 'vendored front-end parser (SESSION never calls it; LOCAL only)'],
  [/^dist\/(package-manifest\.json|[a-z0-9.-]+\.html)$/, 'deployment-package record or frozen release'],
  [/^index\.html$/, 'front-end page'],
  [/^tam-intelligence-os-v[0-9.]+\.html$/, 'frozen single-file release'],
  [/^js\/[a-z0-9/-]+\.js$/, 'front-end module (PHP reads only the js/ files it names)'],
  [/^tools\/browser-qa\/[^/]+$/, 'browser QA tooling'],
  [/^tools\/security\/[^/]+$/, 'security scanning and hook tooling'],
  [/^tools\/verify-[a-z0-9-]+-runtime\.js$/, 'front-end runtime verifier'],
  [/^tools\/(verify-build|build-package|build-single-file|verify-doc-status|release-publish|module-order|app-version|session-shell-chrome|integration-surface-manifest|test-enterprise-session|ux-money-oracle|hostinger-htaccess|install-hooks|check-commit-attribution)\.js$/, 'front-end build/verify tool'],
  [/^tools\/serve-[a-z0-9-]+\.js$/, 'local development server'],
  [/^\.github\/ISSUE_TEMPLATE\/[^/]+$/, 'issue template'],
  [/^\.github\/[^/]+\.md$/, 'GitHub documentation'],
  [/^\.github\/dependabot\.yml$/, 'Dependabot configuration'],
  [/^LICENSE$/, 'licence text'],
];
// Backend dependencies of the database jobs, computed on every run from the code itself.
//
// What backend-db executes: PHP only — server/tests/run.php, PHP workers it spawns, and inline PHP that requires
// server/src/bootstrap.php. All of server/ is already RUN. PHP can reach a file outside server/ only through a
// path that climbs to the repository root (dirname(__DIR__, n) at or above the root). So:
//   1. every such root-reaching expression must be followed by a string literal naming the file; one that is
//      not (a computed path) makes the selector refuse to classify => RUN;
//   2. every repo-relative path literal anywhere in server/ or backend.yml (comments included) is a dependency,
//      and a bare directory literal ('/js/') makes the whole directory one;
//   3. backend-db must not run Node, npm or npx; if it ever does, the files it runs would need their own
//      require/read closure, so the selector refuses to classify => RUN.
// Files reached this way are read by PHP as data (e.g. a test compares js/domain/payroll-lifecycle-aggregate.js
// text), not executed, so nothing they reference is itself a dependency. Returns { files, dirs }.
const DEP_TOP = 'js|tools|css|dist|docs|assets|vendor';
function backendDependencies(root) {
  const tracked = execFileSync('git', ['ls-files', '-z', '--', 'server', '.github/workflows/backend.yml'], { cwd: root, encoding: 'utf8' })
    .split('\0').filter(Boolean).filter((f) => !f.startsWith('server/vendor/'));
  if (!tracked.some((f) => f.startsWith('server/'))) throw new Error('no backend files found — cannot compute dependencies');
  const files = new Set(); const dirs = new Set();
  // A path literal starts at a non-path character, or right after a quote and a slash ('/js/…' after dirname()).
  const reLiteral = /(?:^|[^A-Za-z0-9_.\/-]|['"]\/)((?:js|tools|css|dist|docs|assets|vendor)\/[A-Za-z0-9_.\/-]*[A-Za-z0-9_-])/g;
  const reDir = new RegExp("['\"]\/?(" + DEP_TOP + ")\/?['\"]", 'g');
  const reClimb = /dirname\(\s*__DIR__\s*,\s*(\d+)\s*\)([^;]{0,200})/g;
  for (const f of tracked) {
    let text;
    try { text = fs.readFileSync(path.join(root, f), 'utf8'); } catch (e) { throw new Error('cannot read ' + f + ': ' + e.message); }
    let m;
    reLiteral.lastIndex = 0; while ((m = reLiteral.exec(text))) files.add(m[1].replace(/\/+$/, ''));
    reDir.lastIndex = 0; while ((m = reDir.exec(text))) dirs.add(m[1]);
    if (f.endsWith('.php')) {
      const depth = f.split('/').length - 1; // directories between the repository root and the file
      reClimb.lastIndex = 0;
      while ((m = reClimb.exec(text))) {
        if (Number(m[1]) < depth) continue; // stays inside server/
        if (!/^\s*\.\s*'\/[A-Za-z0-9_.\/-]+'/.test(m[2])) throw new Error(f + ' reaches the repository root with a computed path — cannot classify');
      }
    }
  }
  const wf = fs.readFileSync(path.join(root, '.github', 'workflows', 'backend.yml'), 'utf8');
  const dbJob = wf.slice(wf.indexOf('\n  backend-db:'));
  if (wf.indexOf('\n  backend-db:') < 0) throw new Error('backend-db job not found — cannot classify');
  if (/(^|[\s;&|(])(node|npm|npx)\s/m.test(dbJob.replace(/^\s*#.*$/gm, ''))) throw new Error('backend-db runs Node — its file closure is not analysed');
  return { files, dirs };
}

function classify(files, root) {
  if (!Array.isArray(files) || files.length === 0) {
    return { run: true, reason: 'no changed-file list (empty or unknown diff) — running by default', detail: [] };
  }
  const deps = backendDependencies(root || ROOT);
  const detail = [];
  for (const f of files) {
    if (typeof f !== 'string' || !f || f.includes('..') || f.startsWith('/')) {
      detail.push([f, 'RUN', 'unusable path']); continue;
    }
    if (ALWAYS_RUN.some((r) => r.test(f))) { detail.push([f, 'RUN', 'backend source, workflow or shared contract']); continue; }
    if (/^\.github\/workflows\/[^/]+\.ya?ml$/.test(f)) {
      // Another workflow is skip-safe only if its current text exists and names nothing backend-related.
      let wf = null;
      try { wf = fs.readFileSync(path.join(root || ROOT, f), 'utf8'); } catch (e) { /* deleted or unreadable => RUN */ }
      if (wf === null || /server\/|php|mariadb|mysql|backend|ci-select/i.test(wf)) { detail.push([f, 'RUN', 'workflow that is or may be backend-related']); continue; }
      detail.push([f, 'skip-safe', 'workflow that names nothing backend-related']); continue;
    }
    const dep = deps.files.has(f) ? f : [...deps.dirs].find((d) => f.startsWith(d + '/'));
    if (dep) { detail.push([f, 'RUN', 'backend dependency, direct or transitive (' + dep + ')']); continue; }
    const safe = SKIP_SAFE.find(([r]) => r.test(f));
    if (safe) { detail.push([f, 'skip-safe', safe[1]]); continue; }
    detail.push([f, 'RUN', 'not in a verified skip-safe class (deny by default)']);
  }
  const blockers = detail.filter((d) => d[1] === 'RUN');
  if (blockers.length) {
    return { run: true, reason: blockers.length + ' changed file(s) can affect the backend, e.g. ' + blockers[0][0] + ' (' + blockers[0][2] + ')', detail };
  }
  const classes = [...new Set(detail.map((d) => d[2]))];
  return { run: false, reason: 'all ' + files.length + ' changed file(s) are skip-safe: ' + classes.join('; '), detail };
}

// pull_request: the PR's own changes (merge-base...head). push: before..after, only when before is an ancestor
// of after (a force-push or unknown history returns null, which means RUN).
function diffFiles(base, head, mode) {
  const sha = /^[0-9a-f]{40}$/;
  if (!sha.test(base || '') || !sha.test(head || '') || /^0+$/.test(base)) return null;
  try {
    execFileSync('git', ['cat-file', '-e', base + '^{commit}'], { cwd: ROOT, stdio: 'ignore' });
    execFileSync('git', ['cat-file', '-e', head + '^{commit}'], { cwd: ROOT, stdio: 'ignore' });
    let range;
    if (mode === 'push') {
      execFileSync('git', ['merge-base', '--is-ancestor', base, head], { cwd: ROOT, stdio: 'ignore' });
      range = base + '..' + head;
    } else {
      range = base + '...' + head;
    }
    return execFileSync('git', ['diff', '--no-renames', '--name-only', '-z', range], { cwd: ROOT, encoding: 'utf8' }).split('\0').filter(Boolean);
  } catch (e) {
    return null;
  }
}

// Duplicate-run check for a push to main. The database suite is skipped only when a pull_request run of THIS
// workflow for the merged PR head (the push commit's second parent) passed every database job (both MariaDB
// versions), AND each of those jobs recorded — in a step named "Tested tree <sha>" that compares the checkout it
// actually tested (the pull_request merge ref, not the PR head) — exactly the tree of the pushed commit, and that
// step succeeded. Identical tree => identical code, tests, migrations and workflow. Any API failure, missing or
// unrecorded tree, skipped, cancelled or failed database job, or a different tree => null (RUN both jobs).
const TESTED_TREE_STEP = /^Tested tree ([0-9a-f]{40})$/;
async function testedTree(head, opts) {
  const sha = /^[0-9a-f]{40}$/;
  if (!sha.test(head || '') || !opts.repo || !opts.token) return null;
  let parents, tree;
  try {
    parents = execFileSync('git', ['rev-list', '--parents', '-n', '1', head], { cwd: ROOT, encoding: 'utf8' }).trim().split(' ').slice(1);
    if (parents.length !== 2) return null;
    tree = execFileSync('git', ['rev-parse', head + '^{tree}'], { cwd: ROOT, encoding: 'utf8' }).trim();
  } catch (e) { return null; }
  const api = opts.api || (async (url) => {
    const r = await fetch('https://api.github.com/repos/' + opts.repo + url, { headers: { authorization: 'Bearer ' + opts.token, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } });
    if (!r.ok) throw new Error('GitHub API ' + r.status);
    return r.json();
  });
  return matchTestedTree(api, opts.workflow, parents[1], tree, opts.dbJobs);
}

async function matchTestedTree(api, workflow, prHead, tree, dbJobs) {
  try {
    const runs = await api('/actions/workflows/' + encodeURIComponent(workflow) + '/runs?event=pull_request&head_sha=' + prHead + '&per_page=20');
    for (const run of (runs.workflow_runs || []).filter((r) => r.head_sha === prHead && r.event === 'pull_request' && r.conclusion === 'success')) {
      const jobs = (await api('/actions/runs/' + run.id + '/jobs?per_page=100')).jobs || [];
      const db = jobs.filter((j) => /^backend-db\b/.test(j.name));
      const treeOf = (j) => {
        const s = (j.steps || []).find((x) => TESTED_TREE_STEP.test(x.name || ''));
        return s && s.conclusion === 'success' ? TESTED_TREE_STEP.exec(s.name)[1] : null;
      };
      if (db.length >= dbJobs && db.every((j) => j.conclusion === 'success' && treeOf(j) === tree)) {
        return { run: run.id, head: prHead, tree, jobs: db.map((j) => j.name) };
      }
    }
  } catch (e) { return null; }
  return null;
}

function emit(result) {
  const reason = result.reason.replace(/[\r\n]+/g, ' ');
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, 'run=' + result.run + '\nreason=' + reason + '\n');
  if (process.env.GITHUB_STEP_SUMMARY) {
    const lines = ['### Database suite: ' + (result.run ? 'RUN' : 'SKIPPED'), '', '- ' + reason, ''];
    for (const [f, v, why] of result.detail.slice(0, 40)) lines.push('- `' + f + '`: ' + v + ' — ' + why);
    if (result.detail.length > 40) lines.push('- … ' + (result.detail.length - 40) + ' more');
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join('\n') + '\n');
  }
  console.log('ci-select: run=' + result.run + ' — ' + reason);
}

async function selftest() {
  const cases = [
    [[], true], [['README.md'], false], [['docs/STATUS.md', 'css/app.css'], false],
    [['server/src/Api/Router.php'], true], [['server/README.md'], true],
    [['.github/workflows/backend.yml'], true], [['.github/workflows/security.yml'], true] /* names .php */, [['.github/workflows/ci.yml'], false],
    [['.github/workflows/gone.yml'], true], [['tools/ci-select.js'], true],
    [['js/domain/payroll-lifecycle-aggregate.js'], true], [['js/domain/commands.js'], true], [['js/core/request-api.js'], true], [['js/core/authz.js'], true], [['js/core/payroll-api.js'], true],
    [['js/people/overtime.js'], true],              // named by a server file (found by the scan, not by a list)
    [['js/core/constants.js'], true],               // named by a server file
    [['js/ui/navigation.js', 'docs/x.md'], false], [['tools/verify-build.js', 'dist/package-manifest.json'], false],
    [['tools/verify-session-audit-runtime.js'], true], // named by a server file
    [['tools/fixtures/anything.json'], true], [['tools/dev/x.js'], true], [['tools/deployment/x.md'], false],
    [['tools/deployment/kit.ps1'], true], [['.gitattributes'], true], [['composer.json'], true],
    [['README.md', 'server/src/x.php'], true], [['../etc/passwd'], true], [['unknown.file'], true],
    // narrowed classes: anything outside the exact skip-safe shapes runs
    [['dist/package/index.html'], true], [['dist/other/x.json'], true], [['vendor/other/x.js'], true], [['assets/new/x.png'], true],
    [['tam-other.html'], true], [['js/core/x.json'], true], [['css/sub/x.css'], true], [['tools/security/sub/x.js'], true],
  ];
  let total = 0; let bad = 0;
  const expect = (ok, name) => { total++; if (!ok) { bad++; console.error('SELFTEST FAIL: ' + name); } };
  for (const [files, want] of cases) {
    const got = classify(files).run;
    expect(got === want, JSON.stringify(files) + ' run=' + got + ' expected ' + want);
  }
  expect(diffFiles('0'.repeat(40), 'a'.repeat(40)) === null, 'zero base must give no diff');
  expect(diffFiles('not-a-sha', 'a'.repeat(40)) === null, 'bad sha must give no diff');

  // Dependency analysis on disposable repositories: how PHP reaches outside server/.
  const os = require('os');
  const scratch = (filesMap) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ci-select-'));
    for (const [p, text] of Object.entries(filesMap)) { fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true }); fs.writeFileSync(path.join(dir, p), text); }
    execFileSync('git', ['init', '-q'], { cwd: dir }); execFileSync('git', ['-c', 'core.autocrlf=false', 'add', '-A'], { cwd: dir, stdio: 'ignore' });
    return dir;
  };
  const wfOk = 'jobs:\n  backend-db:\n    steps:\n      - run: php server/tests/run.php --require-db\n';
  const throwsOn = (dir, files) => { try { classify(files, dir); return false; } catch (e) { return true; } };
  const dirs = [];
  try {
    let d = scratch({ 'server/tests/Unit/T.php': "<?php $s = file_get_contents(dirname(__DIR__, 3) . '/js/a/b.js');", '.github/workflows/backend.yml': wfOk });
    dirs.push(d);
    expect(classify(['js/a/b.js'], d).run === true, 'a file PHP reads through a root-reaching literal runs');
    expect(classify(['js/a/c.js'], d).run === false, 'a sibling PHP never names is skip-safe');
    d = scratch({ 'server/tests/Unit/T.php': '<?php $s = file_get_contents(dirname(__DIR__, 3) . $name);', '.github/workflows/backend.yml': wfOk });
    dirs.push(d);
    expect(throwsOn(d, ['js/a/c.js']), 'a computed root-reaching path refuses to classify (=> RUN)');
    d = scratch({ 'server/tests/Unit/T.php': "<?php $s = file_get_contents(dirname(__DIR__, 2) . $name);", '.github/workflows/backend.yml': wfOk });
    dirs.push(d);
    expect(classify(['js/a/c.js'], d).run === false, 'a computed path that stays inside server/ is fine');
    d = scratch({ 'server/src/L.php': "<?php $p = $root . '/js/' . $n;", '.github/workflows/backend.yml': wfOk });
    dirs.push(d);
    expect(classify(['js/a/c.js'], d).run === true, 'a bare directory literal makes the whole directory a dependency');
    d = scratch({ 'server/src/L.php': '<?php', '.github/workflows/backend.yml': wfOk + '      - run: node tools/x.js\n' });
    dirs.push(d);
    expect(throwsOn(d, ['js/a/c.js']), 'backend-db running Node refuses to classify (=> RUN)');
  } finally {
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }

  // Duplicate-run detection: only an exact, recorded, successful tested tree on every database job counts.
  const T = 'a'.repeat(40); const H = 'b'.repeat(40);
  const job = (name, tree, conclusion = 'success', stepConclusion = 'success') => ({ name, conclusion,
    steps: tree ? [{ name: 'Tested tree ' + tree, conclusion: stepConclusion }] : [] });
  const api = (runs, jobs) => async (url) => {
    if (url === 'THROW') throw new Error('x');
    if (/\/runs\?/.test(url)) return { workflow_runs: runs };
    return { jobs };
  };
  const okRun = [{ id: 1, head_sha: H, event: 'pull_request', conclusion: 'success' }];
  const both = [job('backend-db', T), job('backend-db (MariaDB 11.8.9)', T), job('backend-verify', null)];
  expect(!!(await matchTestedTree(api(okRun, both), 'backend.yml', H, T, 2)), 'both jobs tested the pushed tree => duplicate');
  expect(await matchTestedTree(api(okRun, both), 'backend.yml', H, 'c'.repeat(40), 2) === null, 'a different tree => RUN');
  expect(await matchTestedTree(api(okRun, [job('backend-db', T), job('backend-db (MariaDB 11.8.9)', null)]), 'backend.yml', H, T, 2) === null, 'an unrecorded tree => RUN');
  expect(await matchTestedTree(api(okRun, [job('backend-db', T), job('backend-db (MariaDB 11.8.9)', T, 'skipped')]), 'backend.yml', H, T, 2) === null, 'a skipped database job => RUN');
  expect(await matchTestedTree(api(okRun, [job('backend-db', T), job('backend-db (MariaDB 11.8.9)', T, 'success', 'failure')]), 'backend.yml', H, T, 2) === null, 'a failed tree check => RUN');
  expect(await matchTestedTree(api(okRun, [job('backend-db', T)]), 'backend.yml', H, T, 2) === null, 'only one MariaDB job => RUN');
  expect(await matchTestedTree(api([{ ...okRun[0], conclusion: 'failure' }], both), 'backend.yml', H, T, 2) === null, 'a failed run => RUN');
  expect(await matchTestedTree(api([{ ...okRun[0], head_sha: 'c'.repeat(40) }], both), 'backend.yml', H, T, 2) === null, 'a run for another head => RUN');
  expect(await matchTestedTree(async () => { throw new Error('API down'); }, 'backend.yml', H, T, 2) === null, 'an API failure => RUN');
  console.log('ci-select selftest: ' + (total - bad) + '/' + total + ' passed');
  return bad ? 1 : 0;
}

async function main(argv) {
  if (argv.includes('--selftest')) return selftest();
  const arg = (k) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : null; };
  const mode = argv.includes('--push') ? 'push' : 'pull_request';
  let files = null;
  const fi = argv.indexOf('--files');
  if (fi >= 0) files = argv.slice(fi + 1);
  else files = diffFiles(arg('--base'), arg('--head'), mode);
  let result;
  try { result = classify(files); } catch (e) {
    result = { run: true, reason: 'selector error (' + e.message + ') — running by default', detail: [] };
  }
  if (result.run && mode === 'push') {
    const t = await testedTree(arg('--head'), { repo: process.env.GITHUB_REPOSITORY, token: process.env.GITHUB_TOKEN, workflow: 'backend.yml', dbJobs: 2 });
    if (t) {
      result = { run: false, reason: 'duplicate run: pushed tree ' + t.tree.slice(0, 12) + ' is the tree PR head ' + t.head.slice(0, 12) + ' was tested on'
        + ', whose run ' + t.run + ' passed every database job (' + t.jobs.join(', ') + ')', detail: result.detail };
    }
  }
  emit(result);
  return 0;
}

if (require.main === module) main(process.argv.slice(2)).then((c) => { process.exitCode = c; }, (e) => { console.error('ci-select: ' + e.message); process.exitCode = 1; });
module.exports = { classify, backendDependencies, diffFiles, testedTree, matchTestedTree, ALWAYS_RUN, SKIP_SAFE };

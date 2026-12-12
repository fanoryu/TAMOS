#!/usr/bin/env node
'use strict';
/*
 * fetch-semgrep-rules.js — acquires the pinned Semgrep rules at run time, verified, outside the repository.
 * ----------------------------------------------------------------------------------
 * The Semgrep rules are licensed under the Semgrep Rules License v1.0 (internal business use only; no
 * distribution), so this public repository does not store them (G-H1, Owner GO 2026-12-11). It stores only
 * tools/security/semgrep-rules.lock.json: one upstream commit and, for every approved rule file, its path, git
 * blob id, size and SHA-256. This script turns that lock into a rule directory for one scan:
 *   1. validates the lock (approved repository, 40-hex commit, safe relative paths, expected inventory counts);
 *   2. fetches exactly that commit (depth 1, HTTPS only, no tags) into a temporary BARE repository with an
 *      isolated Git configuration and bounded timeouts — nothing is checked out, so no line-ending conversion,
 *      no symlink, no filter and no hook ever applies, and no upstream file is ever executed;
 *   3. requires every locked path to be a regular file (mode 100644, not a symlink, executable or submodule)
 *      with the locked blob id, then reads its raw bytes and checks size and SHA-256;
 *   4. writes the files into a staging directory beside the destination, re-walks it (only directories and
 *      regular files; exactly the locked set; hashes again) and renames it into place.
 * Any failure exits 3 and leaves no destination directory, so a scan can never run on a partial, unpinned or
 * previously unverified rule set. Output names counts, the commit and the lock digest only — never rule text.
 *
 * The destination must be an absolute path OUTSIDE the working tree (so the rules are never committed,
 * scanned as targets, packaged or seen by the secret scan), must end in a directory named `rules` (Semgrep
 * derives rule ids from the config path; tools/security/semgrep-gate.js strips everything up to the last
 * `rules.`, so the ids and finding fingerprints stay those recorded in .semgrep/reviewed-findings.json), and
 * must not exist yet (no reuse of an earlier download).
 *
 * Usage:
 *   node tools/security/fetch-semgrep-rules.js --dest <absolute path ending in /rules>
 *   node tools/security/fetch-semgrep-rules.js --selftest     offline regression tests (local fixture repository)
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const LOCK_PATH = path.join(__dirname, 'semgrep-rules.lock.json');
// The only external source approved for this download (Owner GO G-H1, CLAUDE.md §20).
const APPROVED_REPOSITORY = 'https://github.com/semgrep/semgrep-rules.git';
const LANGS = ['php', 'javascript', 'yaml'];
const FETCH_TIMEOUT_MS = 120000;
const GIT_TIMEOUT_MS = 30000;
const SAFE_SEGMENT = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/;
// A locked path: <language>/<segments...>/<name>.yaml|.yml, each segment plain (no '.', '..', empty or special).
const safePath = (p) => { const s = p.split('/'); return s.length >= 3 && LANGS.includes(s[0]) && s.every((x) => SAFE_SEGMENT.test(x)) && /\.ya?ml$/.test(p); };

class Refusal extends Error {}
const refuse = (msg) => { throw new Refusal(msg); };
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
// Diagnostics are fixed text: Git's own stderr and exception messages can quote URLs, proxies, paths or content,
// so only an error code that is a plain identifier and a fixed classification are ever printed.
const safeCode = (err) => (err && typeof err.code === 'string' && /^[A-Z][A-Z0-9_]{1,30}$/.test(err.code) ? err.code : 'error');
function gitFailureClass(stderr) {
  const t = String(stderr || '');
  if (/could not resolve (host|proxy)|failed to connect|connection (refused|timed out|reset)|unable to access|operation timed out|ssl|tls|certificate/i.test(t)) return 'source unavailable (network)';
  if (/not our ref|couldn't find remote ref|no such remote ref|unadvertised object|remote error/i.test(t)) return 'commit not available from the source';
  if (/repository .*not found|not found|does not appear to be a git repository|authentication/i.test(t)) return 'repository not available';
  return 'unclassified';
}

function validateLock(lock, approvedRepository) {
  if (!lock || lock.format !== 'tamos-semgrep-rules-lock/1') refuse('lock: unknown format');
  if (lock.repository !== approvedRepository) refuse('lock: repository is not the approved source');
  if (!/^[0-9a-f]{40}$/.test(lock.commit || '')) refuse('lock: commit is not a full 40-hex id');
  const e = lock.expect || {};
  if (!Array.isArray(lock.files) || !Number.isInteger(e.total) || lock.files.length !== e.total) refuse('lock: file count does not match expect.total');
  const seen = new Set();
  const counts = { php: 0, javascript: 0, yaml: 0 };
  for (const f of lock.files) {
    if (!f || typeof f.path !== 'string' || !safePath(f.path)) refuse('lock: unsafe or unexpected path in entry ' + lock.files.indexOf(f));
    if (seen.has(f.path.toLowerCase())) refuse('lock: duplicate path ' + f.path);
    seen.add(f.path.toLowerCase());
    if (!/^[0-9a-f]{40}$/.test(f.gitBlobSha1 || '') || !/^[0-9a-f]{64}$/.test(f.sha256 || '') || !Number.isInteger(f.bytes) || f.bytes <= 0) refuse('lock: bad digest or size for ' + f.path);
    counts[f.path.split('/')[0]] += 1;
  }
  for (const l of LANGS) if (counts[l] !== e[l]) refuse('lock: ' + l + ' count ' + counts[l] + ' does not match expect.' + l + ' ' + e[l]);
  return counts;
}

// Containment by whole path components (never a string prefix: "<repo>/..x" is inside "<repo>"), case-folded on
// Windows, whose file systems are case-insensitive by default.
const parts = (p) => { const r = path.resolve(p); return (process.platform === 'win32' ? r.toLowerCase() : r).split(path.sep).filter(Boolean); };
const within = (parent, child) => { const a = parts(parent); const b = parts(child); return a.length <= b.length && a.every((x, i) => x === b[i]); };
// The physical location of p: the nearest existing ancestor resolved through every symlink and junction
// (realpath.native), plus the components that do not exist yet — those are created below as plain directories.
function physical(p) {
  const rest = [];
  let cur = path.resolve(p);
  for (;;) {
    try { return path.join(fs.realpathSync.native(cur), ...rest); } catch (err) { if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') refuse('--dest cannot be resolved (' + safeCode(err) + ')'); }
    const up = path.dirname(cur);
    if (up === cur) refuse('--dest cannot be resolved (no existing ancestor)');
    rest.unshift(path.basename(cur));
    cur = up;
  }
}
// Trust boundary: the repository and the destination's existing ancestors are not being changed concurrently by
// another, more privileged process. Within that boundary a symlinked or junctioned parent cannot redirect the
// staging directory or the published rules into the checkout: both are checked physically here and again just
// before publication.
function assertOutside(p, root, what) {
  const pr = physical(root); const pp = physical(p);
  if (within(pr, pp) || within(pp, pr) || within(root, p)) refuse(what + ' must be outside the repository working tree (checked physically, through symlinks and junctions)');
}

function validateDest(dest, root) {
  if (typeof dest !== 'string' || !path.isAbsolute(dest)) refuse('--dest must be an absolute path');
  const d = path.resolve(dest);
  if (path.basename(d) !== 'rules') refuse('--dest must end in a directory named "rules" (rule ids and fingerprints depend on it)');
  assertOutside(d, root, '--dest');
  let exists = true;
  try { fs.lstatSync(d); } catch (err) { if (err.code === 'ENOENT') exists = false; else refuse('--dest cannot be inspected (' + safeCode(err) + ')'); }
  if (exists) refuse('--dest already exists; rules are never reused — remove it or choose a new path');
  return d;
}

// Git with an isolated configuration: no system or global config (so no url rewriting, credential helper,
// autocrlf or hooks from the machine), no prompts, only the allowed transport, bounded time.
function gitRunner(gitDir, emptyConfig, opts) {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^GIT_/.test(k)) env[k] = v;
  Object.assign(env, { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: emptyConfig, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '', SSH_ASKPASS: '', GCM_INTERACTIVE: 'never' });
  const base = ['-c', 'core.autocrlf=false', '-c', 'core.symlinks=false', '-c', 'protocol.allow=never', '-c', 'protocol.' + opts.transport + '.allow=always',
    '-c', 'http.lowSpeedLimit=1024', '-c', 'http.lowSpeedTime=30', '-c', 'credential.helper=', '--git-dir=' + gitDir];
  const [bin, ...pre] = Array.isArray(opts.gitBin) ? opts.gitBin : [opts.gitBin || 'git'];
  return (args, timeout, binary) => {
    const r = spawnSync(bin, pre.concat(base, args), { env, timeout: timeout || GIT_TIMEOUT_MS, maxBuffer: 8 * 1024 * 1024, encoding: binary ? 'buffer' : 'utf8', windowsHide: true });
    if (r.error) refuse('git ' + args[0] + ' failed: ' + (r.error.code === 'ETIMEDOUT' ? 'timed out' : safeCode(r.error)));
    if (r.status !== 0) refuse('git ' + args[0] + ' failed (exit ' + (Number.isInteger(r.status) ? r.status : 'signal') + '; ' + gitFailureClass(r.stderr) + ')');
    return r.stdout;
  };
}

// opts: { lock, dest, root, approvedRepository, transport, gitBin (path, or [path, ...prefix args]), fetchTimeoutMs }. Returns a summary or throws.
function acquire(opts) {
  const counts = validateLock(opts.lock, opts.approvedRepository);
  const dest = validateDest(opts.dest, opts.root);
  const lock = opts.lock;
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'tamos-semgrep-git-'));
  const staging = path.join(path.dirname(dest), '.rules.partial-' + crypto.randomBytes(6).toString('hex'));
  let placed = false;
  let createdParent = null;
  try {
    const emptyConfig = path.join(work, 'empty.gitconfig');
    fs.writeFileSync(emptyConfig, '');
    const git = gitRunner(path.join(work, 'repo.git'), emptyConfig, opts);
    git(['init', '--quiet', '--bare']);
    git(['fetch', '--quiet', '--depth', '1', '--no-tags', '--no-write-fetch-head', lock.repository, '+' + lock.commit + ':refs/tamos/pinned'], opts.fetchTimeoutMs || FETCH_TIMEOUT_MS);
    const head = git(['rev-parse', '--verify', 'refs/tamos/pinned^{commit}']).trim();
    if (head !== lock.commit) refuse('fetched commit ' + (/^[0-9a-f]{40}$/.test(head) ? head.slice(0, 12) : '(unrecognised)') + ' is not the pinned commit ' + lock.commit.slice(0, 12));
    // One entry per locked path: a regular file (100644) whose blob id is the locked one.
    const listed = git(['ls-tree', '-r', '-z', '--full-tree', 'refs/tamos/pinned', '--'].concat(lock.files.map((f) => f.path)));
    const tree = new Map();
    for (const rec of listed.split('\0').filter(Boolean)) {
      const m = /^(\d{6}) (\w+) ([0-9a-f]{40})\t([\s\S]+)$/.exec(rec);
      if (!m) refuse('unexpected tree entry');
      if (tree.has(m[4])) refuse('duplicate tree entry');
      tree.set(m[4], { mode: m[1], type: m[2], oid: m[3] });
    }
    for (const p of tree.keys()) if (!lock.files.some((f) => f.path === p)) refuse('unexpected file in upstream listing');
    for (const f of lock.files) {
      const t = tree.get(f.path);
      if (!t) refuse('missing rule at the pinned commit: ' + f.path);
      if (t.mode !== '100644' || t.type !== 'blob') refuse('not a regular file (mode ' + t.mode + ', ' + t.type + '): ' + f.path);
      if (t.oid !== f.gitBlobSha1) refuse('blob id mismatch: ' + f.path);
    }
    createdParent = fs.mkdirSync(path.dirname(dest), { recursive: true }) || null;
    assertOutside(path.dirname(dest), opts.root, 'the destination parent');
    fs.mkdirSync(staging);
    assertOutside(staging, opts.root, 'the staging directory');
    for (const f of lock.files) {
      const bytes = git(['cat-file', 'blob', f.gitBlobSha1], GIT_TIMEOUT_MS, true);
      if (bytes.length !== f.bytes || sha256(bytes) !== f.sha256) refuse('size or SHA-256 mismatch: ' + f.path);
      const out = path.join(staging, ...f.path.split('/'));
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, bytes, { flag: 'wx' });
    }
    // Re-walk what was written: only directories and regular files, exactly the locked set, same hashes.
    const found = [];
    const walk = (dir, rel) => {
      for (const name of fs.readdirSync(dir)) {
        const abs = path.join(dir, name); const r = rel ? rel + '/' + name : name; const st = fs.lstatSync(abs);
        if (st.isDirectory()) walk(abs, r);
        else if (st.isFile()) found.push(r);
        else refuse('unexpected file type in staging');
      }
    };
    walk(staging, '');
    const want = new Map(lock.files.map((f) => [f.path, f]));
    if (found.length !== want.size || found.some((p) => !want.has(p))) refuse('staging does not hold exactly the locked files');
    for (const p of found) if (sha256(fs.readFileSync(path.join(staging, ...p.split('/')))) !== want.get(p).sha256) refuse('SHA-256 changed after write: ' + p);
    // Revalidate just before publication: the parent is still physically outside the repository, the staging
    // directory still sits in it, and nothing has appeared at the destination.
    assertOutside(dest, opts.root, '--dest');
    if (!within(physical(path.dirname(dest)), physical(staging)) || fs.existsSync(dest)) refuse('--dest changed during the download');
    fs.renameSync(staging, dest);
    placed = true;
    return { commit: lock.commit, total: lock.files.length, counts, dest };
  } finally {
    if (!placed) {
      fs.rmSync(staging, { recursive: true, force: true });
      // Remove only the parent directories this run created (they can hold nothing else of ours).
      if (createdParent) { try { fs.rmSync(createdParent, { recursive: true, force: true }); } catch (e) { /* best effort */ } }
    }
    fs.rmSync(work, { recursive: true, force: true });
  }
}

function main(argv) {
  if (argv.includes('--selftest')) return selftest();
  const i = argv.indexOf('--dest');
  try {
    if (i < 0 || !argv[i + 1]) refuse('usage: fetch-semgrep-rules.js --dest <absolute path ending in /rules>');
    const raw = fs.readFileSync(LOCK_PATH);
    let lock;
    try { lock = JSON.parse(raw.toString('utf8')); } catch (e) { refuse('lock: not valid JSON'); }
    const s = acquire({ lock, dest: argv[i + 1], root: ROOT, approvedRepository: APPROVED_REPOSITORY, transport: 'https' });
    console.log(`fetch-semgrep-rules: verified ${s.total} rule files (php ${s.counts.php}, javascript ${s.counts.javascript}, yaml ${s.counts.yaml}) `
      + `at ${s.commit}; lock sha256 ${sha256(raw)}`);
    return 0;
  } catch (e) {
    const msg = e instanceof Refusal ? e.message : 'internal error (' + safeCode(e) + ')';
    console.error('fetch-semgrep-rules: FAILED — ' + msg + '. No rule set was produced; the scan must not run (INCOMPLETE).');
    if (process.env.GITHUB_ACTIONS) console.log('::error::Semgrep rules could not be verified — scan INCOMPLETE');
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, '### Semgrep: INCOMPLETE\n\nThe pinned rules could not be downloaded or verified; no scan ran.\n');
    return 3;
  }
}

// Offline tests against a local fixture repository with fabricated rule files (no upstream content).
function selftest() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tamos-fetch-selftest-'));
  const fakeRoot = path.join(tmp, 'repo');
  fs.mkdirSync(fakeRoot);
  const emptyGc = path.join(tmp, 'empty.gitconfig');
  fs.writeFileSync(emptyGc, '');
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: emptyGc, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid' };
  const g = (cwd, args, input) => {
    const r = spawnSync('git', ['-c', 'core.autocrlf=false'].concat(args), { cwd, env, encoding: 'utf8', input });
    if (r.status !== 0) throw new Error('fixture git ' + args.join(' ') + ': ' + r.stderr);
    return r.stdout.trim();
  };
  const up = path.join(tmp, 'upstream');
  fs.mkdirSync(up);
  g(up, ['init', '-q']);
  const content = {
    'php/lang/a.yaml': 'rules:\n- id: fixture-php-a\n',
    'php/lang/b.yaml': 'rules:\n- id: fixture-php-b\n',
    'javascript/x/c.yaml': 'rules:\n- id: fixture-js-c\n',
    'yaml/gha/d.yml': 'rules:\n- id: fixture-yaml-d\n',
  };
  for (const [p, c] of Object.entries(content)) { fs.mkdirSync(path.join(up, path.dirname(p)), { recursive: true }); fs.writeFileSync(path.join(up, p), c); }
  fs.writeFileSync(path.join(up, 'php', 'lang', 'a.php'), '<?php // fixture target, never executed\n');
  g(up, ['add', '-A']); g(up, ['commit', '-q', '-m', 'one']);
  const c1 = g(up, ['rev-parse', 'HEAD']);
  // Second commit: one byte changed in a.yaml, a symlink at c.yaml's sibling, an executable rule, a CRLF copy.
  fs.writeFileSync(path.join(up, 'php', 'lang', 'a.yaml'), 'rules:\n- id: fixture-php-A\n');
  fs.writeFileSync(path.join(up, 'yaml', 'gha', 'd.yml'), 'rules:\r\n- id: fixture-yaml-d\r\n');
  g(up, ['add', '-A']);
  const blobOf = (c) => g(up, ['hash-object', '-w', '--stdin'], c);
  g(up, ['update-index', '--add', '--cacheinfo', '120000,' + blobOf('a.yaml') + ',php/lang/link.yaml']);
  g(up, ['update-index', '--add', '--cacheinfo', '100755,' + blobOf('rules:\n- id: exec\n') + ',javascript/x/exec.yaml']);
  g(up, ['commit', '-q', '-m', 'two']);
  const c2 = g(up, ['rev-parse', 'HEAD']);
  const url = 'file:///' + up.split(path.sep).join('/').replace(/^\/+/, '');
  const entry = (p, c) => { const b = Buffer.from(c); return { path: p, gitBlobSha1: g(up, ['hash-object', '--stdin'], c), sha256: sha256(b), bytes: b.length }; };
  const goodFiles = Object.entries(content).map(([p, c]) => entry(p, c));
  const lockOf = (over) => ({ format: 'tamos-semgrep-rules-lock/1', repository: url, commit: c1, expect: { total: 4, php: 2, javascript: 1, yaml: 1 }, files: goodFiles, ...over });
  let n = 0;
  const dest = () => path.join(tmp, 'out' + (++n), 'rules');
  const run = (lock, d, extra) => { try { return { ok: true, s: acquire({ lock, dest: d, root: fakeRoot, approvedRepository: url, transport: 'file', ...extra }) }; } catch (e) { return { ok: false, msg: e.message }; } };
  // After a refusal: no destination, no staging directory, and no parent directory that the run created.
  const noDest = (d, parentExisted) => !fs.existsSync(d) && (parentExisted ? !fs.readdirSync(path.dirname(d)).some((x) => x.startsWith('.rules.partial-')) : !fs.existsSync(path.dirname(d)));
  const MARKER = 'ZQX-MARKER-' + crypto.randomBytes(4).toString('hex');
  // A fake git whose fetch hangs (interrupted transfer) or exits 0 without fetching (incomplete download).
  const fake = (mode) => {
    const f = path.join(tmp, 'fake-git-' + mode + '.js');
    fs.writeFileSync(f, "const {spawnSync}=require('child_process');const a=process.argv.slice(2);\n"
      + "if(a.includes('fetch')){" + (mode === 'hang' ? 'setTimeout(()=>{},60000);return;' : mode === 'empty' ? 'process.exit(0);'
        : mode === 'swapparent' ? "}\nif(a.includes('cat-file')&&process.env.TAMOS_SWAP_PARENT&&!require('fs').existsSync(process.env.TAMOS_SWAP_PARENT+'.moved')){const fs=require('fs');fs.renameSync(process.env.TAMOS_SWAP_PARENT,process.env.TAMOS_SWAP_PARENT+'.moved');fs.symlinkSync(process.env.TAMOS_SWAP_TARGET,process.env.TAMOS_SWAP_PARENT,'junction');"
        : mode === 'noisy' ? "process.stdout.write('" + MARKER + " out\\n');process.stderr.write('fatal: unable to frob " + MARKER + " rules: - id: x\\n');process.exit(128);"
        : "const i=a.findIndex(x=>/^\\+[0-9a-f]{40}:/.test(x));a[i]='+'+process.env.TAMOS_SWAP_TO+a[i].slice(41);") + "}\n"
      + "const r=spawnSync('git',a,{stdio:'inherit'});process.exit(r.status===null?1:r.status);\n");
    return [process.execPath, f];
  };
  const cases = [];
  const expectFail = (name, lock, re, extra, d) => { d = d || dest(); const pe = path.isAbsolute(d) && fs.existsSync(path.dirname(d)); const r = run(lock, d, extra);
    cases.push([name, !r.ok && re.test(r.msg) && (!path.isAbsolute(d) || noDest(d, pe)), r.msg]); };
  const blocked = [];
  // A link (junction on Windows, symlink elsewhere) from outside the repository to a directory; null if the platform refuses.
  const link = (target, at, type) => { try { fs.symlinkSync(target, at, type); return at; } catch (e) { if (e.code === 'EPERM' || e.code === 'EACCES') return null; throw e; } };
  // Success: exact bytes, exact inventory, nothing else (the fixture's .php target is not written).
  { const d = dest(); const r = run(lockOf({}), d); const got = r.ok ? fs.readdirSync(d, { recursive: true }).map((x) => String(x).split(path.sep).join('/')).filter((x) => /\.ya?ml$/.test(x)).sort() : [];
    cases.push(['verified acquisition => exact locked files, raw bytes', r.ok && got.join() === Object.keys(content).sort().join() && fs.readFileSync(path.join(d, 'php', 'lang', 'a.yaml'), 'utf8') === content['php/lang/a.yaml']
      && !fs.existsSync(path.join(d, 'php', 'lang', 'a.php')), r.msg]); }
  // Global autocrlf=true on the machine cannot convert bytes (isolated config, no checkout).
  { const saved = process.env.GIT_CONFIG_GLOBAL; const gc = path.join(tmp, 'crlf.gitconfig'); fs.writeFileSync(gc, '[core]\n\tautocrlf = true\n'); process.env.GIT_CONFIG_GLOBAL = gc;
    const d = dest(); const r = run(lockOf({}), d); process.env.GIT_CONFIG_GLOBAL = saved;
    cases.push(['machine autocrlf=true => bytes unchanged (LF kept)', r.ok && !fs.readFileSync(path.join(d, 'php', 'lang', 'b.yaml'), 'utf8').includes('\r'), r.msg]); }
  expectFail('unavailable upstream => refused', lockOf({ repository: url + '-missing' }), /git fetch failed/, { approvedRepository: url + '-missing' });
  expectFail('repository other than the approved one => refused', lockOf({ repository: url + '-other' }), /not the approved source/);
  expectFail('commit absent upstream => refused', lockOf({ commit: 'f'.repeat(40) }), /git fetch failed/);
  expectFail('different (existing) commit => blob mismatch refused', lockOf({ commit: c2 }), /blob id mismatch|not a regular file/);
  expectFail('missing rule => refused', lockOf({ expect: { total: 5, php: 3, javascript: 1, yaml: 1 }, files: goodFiles.concat([entry('php/lang/zz.yaml', 'rules: []\n')]) }), /missing rule/);
  expectFail('additional unexpected rule beyond the approved inventory => refused', lockOf({ files: goodFiles.concat([entry('php/lang/zz.yaml', 'rules: []\n')]) }), /count does not match/);
  { const d = dest(); fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, 'extra.yaml'), 'x');
    const r = run(lockOf({}), d); cases.push(['pre-existing destination (possible stale or extra rules) => refused, untouched', !r.ok && /already exists/.test(r.msg) && fs.readdirSync(d).join() === 'extra.yaml', r.msg]); }
  const flipped = goodFiles.map((f, i) => (i === 0 ? { ...f, sha256: (f.sha256[0] === '0' ? '1' : '0') + f.sha256.slice(1) } : f));
  expectFail('single-byte modification (hash) => refused', lockOf({ files: flipped }), /SHA-256 mismatch/);
  const oneByte = goodFiles.map((f) => (f.path === 'php/lang/a.yaml' ? entry(f.path, 'rules:\n- id: fixture-php-A\n') : f));
  expectFail('single-byte modification upstream (other commit) => refused', lockOf({ commit: c2, files: oneByte }), /blob id mismatch|not a regular file/);
  expectFail('unsafe path ../ => refused', lockOf({ files: goodFiles.map((f, i) => (i ? f : { ...f, path: 'php/../../x.yaml' })) }), /unsafe or unexpected path/);
  expectFail('absolute path => refused', lockOf({ files: goodFiles.map((f, i) => (i ? f : { ...f, path: '/etc/x.yaml' })) }), /unsafe or unexpected path/);
  expectFail('backslash path => refused', lockOf({ files: goodFiles.map((f, i) => (i ? f : { ...f, path: 'php\\lang\\a.yaml' })) }), /unsafe or unexpected path/);
  const withLink = (p, c, mode) => ({ path: p, gitBlobSha1: g(up, ['hash-object', '--stdin'], c), sha256: sha256(Buffer.from(c)), bytes: Buffer.byteLength(c), mode });
  expectFail('symlink at a locked path => refused', lockOf({ commit: c2, expect: { total: 2, php: 1, javascript: 0, yaml: 1 }, files: [withLink('php/lang/link.yaml', 'a.yaml'), entry('yaml/gha/d.yml', 'rules:\r\n- id: fixture-yaml-d\r\n')] }), /not a regular file \(mode 120000/);
  expectFail('executable file at a locked path => refused', lockOf({ commit: c2, expect: { total: 2, php: 1, javascript: 1, yaml: 0 }, files: [entry('php/lang/b.yaml', content['php/lang/b.yaml']), entry('javascript/x/exec.yaml', 'rules:\n- id: exec\n')] }), /not a regular file \(mode 100755/);
  expectFail('line-ending conversion (CRLF bytes vs LF lock) => refused', lockOf({ commit: c2, expect: { total: 1, php: 0, javascript: 0, yaml: 1 }, files: [entry('yaml/gha/d.yml', content['yaml/gha/d.yml'])] }), /blob id mismatch/);
  { const lf = entry('yaml/gha/d.yml', content['yaml/gha/d.yml']); const crlfHash = { ...lf, sha256: sha256(Buffer.from('rules:\r\n- id: fixture-yaml-d\r\n')) };
    expectFail('LF blob but CRLF hash in lock => refused', lockOf({ expect: { total: 1, php: 0, javascript: 0, yaml: 1 }, files: [crlfHash] }), /SHA-256 mismatch/); }
  expectFail('interrupted download (fetch hangs) => timed out, refused', lockOf({}), /timed out/, { gitBin: fake('hang'), fetchTimeoutMs: 3000 });
  expectFail('incomplete download (fetch ends without the commit) => refused', lockOf({}), /git rev-parse failed/, { gitBin: fake('empty') });
  { process.env.TAMOS_SWAP_TO = c2; expectFail('source serves a different commit under the pinned name => refused', lockOf({}), /is not the pinned commit/, { gitBin: fake('swap') }); delete process.env.TAMOS_SWAP_TO; }
  expectFail('per-language counts differ from the approved inventory => refused', lockOf({ expect: { total: 4, php: 3, javascript: 0, yaml: 1 } }), /php count 2 does not match/);
  expectFail('destination inside the repository => refused', lockOf({}), /^--dest must be outside the repository/, {}, path.join(fakeRoot, 'cache', 'rules'));
  expectFail('destination <repo>/..fixture/rules (name starting with "..", inside the repository) => refused', lockOf({}), /^--dest must be outside the repository/, {}, path.join(fakeRoot, '..fixture', 'rules'));
  { const before = fs.readdirSync(fakeRoot).join();
    const j = link(fakeRoot, path.join(tmp, 'junction-to-repo'), 'junction');
    if (j) expectFail('junction parent into the repository, missing descendants => refused, nothing created in the repository', lockOf({}), /^--dest must be outside the repository/, {}, path.join(j, 'cache', 'deep', 'rules'));
    else blocked.push('junction parent (platform refused to create a junction)');
    const sl = link(fakeRoot, path.join(tmp, 'symlink-to-repo'), 'dir');
    if (sl) expectFail('symlink parent into the repository, missing descendants => refused, nothing created in the repository', lockOf({}), /^--dest must be outside the repository/, {}, path.join(sl, 'cache', 'deep', 'rules'));
    else blocked.push('symlink parent (platform refused to create a directory symlink: needs Developer Mode or admin on Windows; runs on Linux CI)');
    const viaRoot = link(fakeRoot, path.join(tmp, 'root-alias'), 'junction');
    if (viaRoot) { const d = path.join(fakeRoot, 'c2', 'rules'); const r = run(lockOf({}), d, { root: viaRoot });
      cases.push(['repository root given through a link, destination physically inside => refused', !r.ok && /^--dest must be outside the repository/.test(r.msg) && noDest(d, false), r.msg]); }
    // The parent is replaced by a link into the repository after staging (outside the supported trust boundary, but
    // the pre-publication re-check must still refuse to publish into the repository).
    if (j) { const parent = path.join(tmp, 'swapped-parent'); const d = path.join(parent, 'rules'); fs.mkdirSync(parent);
      process.env.TAMOS_SWAP_PARENT = parent; process.env.TAMOS_SWAP_TARGET = fakeRoot;
      const r = run(lockOf({}), d, { gitBin: fake('swapparent') }); delete process.env.TAMOS_SWAP_PARENT; delete process.env.TAMOS_SWAP_TARGET;
      const swapped = fs.existsSync(parent + '.moved');
      cases.push(['destination parent swapped for a link into the repository during the download => refused before publication, no rules left in the repository',
        swapped && !r.ok && /outside the repository|changed during the download/.test(r.msg) && !fs.existsSync(path.join(fakeRoot, 'rules')) && !fs.readdirSync(fakeRoot).some((x) => x.startsWith('.rules.partial-')), r.msg]); }
    cases.push(['no directory or file created inside the repository by any refused destination', fs.readdirSync(fakeRoot).join() === before, fs.readdirSync(fakeRoot).join()]); }
  // Git's own diagnostics never reach the message: a failing git that prints a marker yields only a fixed class.
  { const d = dest(); const r = run(lockOf({}), d, { gitBin: fake('noisy') });
    cases.push(['git failure output (marker) is not echoed; fixed classification only', !r.ok && /git fetch failed \(exit 128; unclassified\)/.test(r.msg) && !/zqx-marker/i.test(r.msg) && noDest(d, false), r.msg]); }
  expectFail('destination not named rules => refused', lockOf({}), /named "rules"/, {}, path.join(tmp, 'outx', 'semgrep'));
  expectFail('relative destination => refused', lockOf({}), /absolute path/, {}, 'cache/rules');
  expectFail('bad lock format => refused', lockOf({ format: 'x' }), /unknown format/);
  expectFail('short commit id => refused', lockOf({ commit: c1.slice(0, 12) }), /full 40-hex/);
  expectFail('duplicate path => refused', lockOf({ expect: { total: 5, php: 3, javascript: 1, yaml: 1 }, files: goodFiles.concat([goodFiles[0]]) }), /duplicate path/);
  // The committed lock passes validation and pins the approved inventory.
  { let ok = false; let msg = ''; try { const l = JSON.parse(fs.readFileSync(LOCK_PATH, 'utf8')); const c = validateLock(l, APPROVED_REPOSITORY);
    ok = l.files.length === 83 && c.php === 36 && c.javascript === 35 && c.yaml === 12; } catch (e) { msg = e.message; }
    cases.push(['committed lock: approved source, 83 files (php 36, javascript 35, yaml 12)', ok, msg]); }
  fs.rmSync(tmp, { recursive: true, force: true });
  let bad = 0;
  for (const [name, ok, msg] of cases) if (!ok) { bad++; console.error('SELFTEST FAIL: ' + name + (msg ? ' — ' + msg : '')); }
  for (const b of blocked) console.log('fetch-semgrep-rules selftest: BLOCKED (not run, not counted as passed): ' + b);
  console.log('fetch-semgrep-rules selftest: ' + (cases.length - bad) + '/' + cases.length + ' passed' + (blocked.length ? ', ' + blocked.length + ' blocked on this platform' : ''));
  return bad ? 1 : 0;
}

module.exports = { acquire, validateLock, validateDest, APPROVED_REPOSITORY };

if (require.main === module) process.exitCode = main(process.argv.slice(2));

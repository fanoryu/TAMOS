#!/usr/bin/env node
'use strict';
/*
 * semgrep-gate.js — turns a Semgrep CE JSON result into a redacted, fail-closed verdict.
 * ----------------------------------------------------------------------------------
 * Exit 3  INCOMPLETE: a scanner error (timeout, parse error, an unreviewed partial parse), an in-scope tracked
 *         file that was not scanned, or unusable input. An incomplete scan is never reported as clean.
 * Exit 1  NEW FINDINGS: a finding whose fingerprint is not recorded in .semgrep/reviewed-findings.json, or MORE
 *         occurrences of a recorded fingerprint than were recorded (the same code pattern copied again).
 * Exit 0  no new findings in a complete scan. The verdict then says which of two states holds:
 *           CLEAN                       every finding was individually reviewed and no partial parse remains;
 *           NO NEW FINDINGS — NOT CLEAN pattern-triaged (unreviewed) findings or reviewed partial parses remain.
 *         Only the first is a clean result; the second is printed as a warning on every run.
 *
 * A finding's fingerprint is SHA-256 over (rule id, file path, whitespace-normalised matched source), so it
 * survives line moves but changes when the matched code changes. Identical matched text in the same file under
 * the same rule shares a fingerprint; each record therefore carries the number of occurrences it covers.
 * Output is redacted: rule, path, line and a short fingerprint only — never source text.
 *
 * Usage:
 *   node tools/security/semgrep-gate.js <semgrep.json>          gate (CI and local)
 *   node tools/security/semgrep-gate.js <semgrep.json> --list   print every finding's fingerprint (for review)
 *   node tools/security/semgrep-gate.js --selftest              focused regression tests (no Semgrep needed)
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');

const slash = (p) => String(p).split(path.sep).join('/');

function inScope(scope, p) {
  if (!scope.extensions.some((e) => p.endsWith(e))) return false;
  if (scope.exclude.some((x) => p === x || p.startsWith(x.replace(/\/?$/, '/')))) return false;
  return true;
}

function ruleId(checkId) {
  const i = checkId.lastIndexOf('rules.');
  return i >= 0 ? checkId.slice(i + 'rules.'.length) : checkId;
}

// Everything printed comes from the repository or from a closed vocabulary — never free text from the Semgrep
// result, whose messages can quote rule definitions. A value that fails these checks is replaced by a placeholder.
const SAFE_ID = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}$/;
const SAFE_TYPE = /^[A-Za-z][A-Za-z0-9 _-]{0,59}$/;
const SEVERITIES = ['INFO', 'WARNING', 'ERROR', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'EXPERIMENT', 'INVENTORY'];
const isLine = (n) => Number.isInteger(n) && n > 0 && n < 1e7;
class Malformed extends Error {}

function fingerprintOf(rule, file, lines, startLine, endLine) {
  const text = lines.slice(startLine - 1, endLine).join('\n').replace(/\s+/g, ' ').trim();
  return crypto.createHash('sha256').update(rule + '\0' + file + '\0' + text).digest('hex');
}

// Pure evaluation. input: { tracked: [paths], data: semgrep JSON, reviewed: reviewed-findings doc,
// linesOf: (path) => array of source lines or null }.
function evaluate(input) {
  const { tracked, data, reviewed, linesOf } = input;
  const scanned = new Set((data && data.paths && Array.isArray(data.paths.scanned) ? data.paths.scanned : []).filter((p) => typeof p === 'string').map(slash));
  const notScanned = tracked.filter((p) => !scanned.has(p));
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Malformed('result is not an object');
  if (data.results !== undefined && !Array.isArray(data.results)) throw new Malformed('results is not a list');
  if (data.errors !== undefined && !Array.isArray(data.errors)) throw new Malformed('errors is not a list');
  const trackedSet = new Set(input.repoFiles || tracked);
  // Only a path of a file in this working tree is printed; anything else (a rule file, free text) is withheld.
  const shown = (p) => (typeof p === 'string' && p !== '' && !path.isAbsolute(p) && !/^[A-Za-z]:/.test(p) && !p.split('/').includes('..')
    && (trackedSet.has(p) || linesOf(p) !== null) ? p : '(path outside the working tree)');
  const allErrors = (data.errors || []).map((e) => {
    if (!e || typeof e !== 'object') throw new Malformed('an error entry is not an object');
    const rawType = Array.isArray(e.type) ? e.type[0] : e.type;
    const type = typeof rawType === 'string' && SAFE_TYPE.test(rawType) ? rawType : '(unrecognised error type)';
    const rawFile = typeof e.path === 'string' ? slash(e.path) : '-';
    const file = rawFile === '-' ? rawFile : shown(rawFile);
    const m = /in rule '([^']+)'/.exec(typeof e.message === 'string' ? e.message : '');
    const rid = m ? ruleId(m[1]) : null;
    const spans = Array.isArray(e.type) && Array.isArray(e.type[1]) ? e.type[1] : [];
    const lineNos = [...new Set(spans.map((s) => s && s.start && s.start.line).filter(isLine))].sort((a, b) => a - b);
    let snippet = null;
    const src = file !== '-' ? linesOf(file) : null;
    if (lineNos.length && src) snippet = crypto.createHash('sha256').update(lineNos.map((n) => (src[n - 1] || '').trim()).join('\n')).digest('hex');
    return { type, path: file, rule: rid && SAFE_ID.test(rid) ? rid : (rid ? '(unrecognised rule id)' : null), lines: lineNos, snippet };
  });
  const results = (data.results || []).map((r) => {
    if (!r || typeof r !== 'object' || typeof r.check_id !== 'string' || typeof r.path !== 'string' || !r.start || !r.end || !isLine(r.start.line) || !isLine(r.end.line)) throw new Malformed('a result entry has an unexpected shape');
    const file = slash(r.path);
    const rule = ruleId(r.check_id);
    if (!SAFE_ID.test(rule)) throw new Malformed('a result entry has an unexpected rule id');
    const src = linesOf(file);
    const sev = r.extra && r.extra.severity;
    return { rule, path: shown(file), line: r.start.line, severity: SEVERITIES.includes(sev) ? sev : '?',
      fp: src ? fingerprintOf(rule, file, src, r.start.line, r.end.line) : null };
  });
  const unreadable = results.filter((r) => !r.fp);

  const knownPartial = reviewed.knownPartialParses || [];
  const isKnownPartial = (e) => e.type === 'PartialParsing' && knownPartial.some((k) => k.rule === e.rule && k.path === e.path
    && JSON.stringify(k.lines) === JSON.stringify(e.lines) && k.snippetSha256 === e.snippet);
  const partials = allErrors.filter(isKnownPartial);
  const errors = allErrors.filter((e) => !isKnownPartial(e));

  const records = new Map();
  for (const f of reviewed.findings) {
    if (records.has(f.fingerprint)) throw new Error('reviewed-findings.json lists fingerprint ' + f.fingerprint.slice(0, 16) + ' twice');
    records.set(f.fingerprint, f);
  }
  const byFp = new Map();
  for (const r of results.filter((x) => x.fp)) { if (!byFp.has(r.fp)) byFp.set(r.fp, []); byFp.get(r.fp).push(r); }
  const fresh = [];      // unknown fingerprint
  const extra = [];      // known fingerprint, more occurrences than recorded
  let reviewedCount = 0; let triagedCount = 0;
  for (const [fp, occ] of byFp) {
    const rec = records.get(fp);
    if (!rec) { fresh.push(...occ); continue; }
    const allowed = Number.isInteger(rec.occurrences) && rec.occurrences > 0 ? rec.occurrences : 1;
    if (occ.length > allowed) extra.push({ ...occ[0], recorded: allowed, found: occ.length });
    const counted = Math.min(occ.length, allowed);
    if (rec.status === 'reviewed') reviewedCount += counted; else triagedCount += counted;
  }
  const stale = reviewed.findings.filter((f) => !byFp.has(f.fingerprint) || byFp.get(f.fingerprint).length < (f.occurrences || 1));

  const incomplete = errors.length > 0 || notScanned.length > 0 || tracked.length === 0 || unreadable.length > 0;
  let verdict; let exit;
  if (incomplete) { verdict = 'INCOMPLETE'; exit = 3; }
  else if (fresh.length || extra.length) { verdict = 'NEW FINDINGS'; exit = 1; }
  else if (triagedCount > 0 || partials.length > 0) { verdict = 'NO NEW FINDINGS — NOT CLEAN'; exit = 0; }
  else { verdict = 'CLEAN'; exit = 0; }
  return { verdict, exit, tracked: tracked.length, scanned: scanned.size, results, errors, partials, notScanned, unreadable,
    fresh, extra, stale, reviewedCount, triagedCount };
}

function report(v) {
  const out = [];
  out.push(`semgrep-gate: ${v.tracked} in-scope tracked files, ${v.scanned} scanned, ${v.results.length} findings `
    + `(${v.reviewedCount} individually reviewed, ${v.triagedCount} pattern-triaged only, ${v.fresh.length} NEW, `
    + `${v.extra.reduce((a, e) => a + e.found - e.recorded, 0)} extra occurrences), ${v.errors.length} scanner errors`);
  for (const e of v.errors) out.push(`  [SCANNER ERROR] ${e.type} ${e.path}${e.rule ? ' rule ' + e.rule : ''}${e.lines.length ? ' lines ' + e.lines.join(',') : ''}`);
  for (const e of v.partials) out.push(`  [PARTIAL, REVIEWED — coverage gap] ${e.rule} could not parse ${e.path} lines ${e.lines.join(',')} (rest of file analysed)`);
  for (const p of v.notScanned.slice(0, 50)) out.push(`  [NOT SCANNED] ${p}`);
  if (v.notScanned.length > 50) out.push(`  [NOT SCANNED] … ${v.notScanned.length - 50} more`);
  for (const r of v.unreadable) out.push(`  [UNREADABLE] ${r.rule} ${r.path}:${r.line} (cannot fingerprint)`);
  for (const r of v.fresh) out.push(`  [NEW] ${r.severity} ${r.rule} ${r.path}:${r.line} fp=${r.fp.slice(0, 16)}`);
  for (const r of v.extra) out.push(`  [NEW OCCURRENCE] ${r.rule} ${r.path} fp=${r.fp.slice(0, 16)}: ${r.found} found, ${r.recorded} recorded`);
  for (const f of v.stale) out.push(`  [RESOLVED?] recorded finding reported fewer times: ${f.rule} ${f.path} fp=${f.fingerprint.slice(0, 16)}`);
  return out;
}

function summaryLines(v) {
  return [`### Semgrep: ${v.verdict}`, '', `- in-scope tracked files: ${v.tracked}; scanned: ${v.scanned}`,
    `- findings: ${v.results.length}; individually reviewed: ${v.reviewedCount}; pattern-triaged only (NOT reviewed): ${v.triagedCount}`,
    `- new findings: ${v.fresh.length}; new occurrences of a recorded pattern: ${v.extra.length}`,
    `- scanner errors (timeouts, parse errors): ${v.errors.length}; files not scanned: ${v.notScanned.length}`,
    `- reviewed partial parses (coverage gap; rest of file analysed): ${v.partials.length}`,
    `- recorded findings reported fewer times: ${v.stale.length}`];
}

function main(argv) {
  if (argv.includes('--selftest')) return selftest();
  let data;
  try { data = JSON.parse(fs.readFileSync(argv[0], 'utf8')); } catch (e) {
    // Fixed text only: a parser message can quote the content it failed on.
    const why = e instanceof SyntaxError ? 'not valid JSON' : e && e.code === 'ENOENT' ? 'file missing' : 'unreadable';
    console.error('semgrep-gate: INCOMPLETE — no usable Semgrep result (' + why + ')');
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, '### Semgrep: INCOMPLETE\n\nNo usable Semgrep result.\n');
    return 3;
  }
  const scope = JSON.parse(fs.readFileSync(path.join(ROOT, '.semgrep', 'scope.json'), 'utf8'));
  const repoFiles = execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8' }).split('\n').filter(Boolean);
  const tracked = repoFiles.filter((p) => inScope(scope, p));
  const linesOf = (p) => { try { return fs.readFileSync(path.join(ROOT, p), 'utf8').split(/\r?\n/); } catch (e) { return null; } };
  if (argv.includes('--list')) {
    const v = evaluate({ tracked, repoFiles, data, reviewed: { findings: [] }, linesOf });
    for (const r of v.results) console.log(JSON.stringify({ fingerprint: r.fp, rule: r.rule, path: r.path, line: r.line }));
    return 0;
  }
  const reviewed = JSON.parse(fs.readFileSync(path.join(ROOT, '.semgrep', 'reviewed-findings.json'), 'utf8'));
  let v;
  try { v = evaluate({ tracked, repoFiles, data, reviewed, linesOf }); } catch (e) {
    const why = e instanceof Malformed ? 'malformed Semgrep result: ' + e.message : /twice$/.test(e.message) ? e.message : 'malformed Semgrep result';
    console.error('semgrep-gate: INCOMPLETE — ' + why);
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, '### Semgrep: INCOMPLETE\n\nMalformed Semgrep result.\n');
    return 3;
  }
  console.log(report(v).join('\n'));
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summaryLines(v).join('\n') + '\n');
  if (v.exit === 3) console.error('semgrep-gate: INCOMPLETE — scanner errors or unscanned files; this is not a clean result');
  else if (v.exit === 1) console.error('semgrep-gate: NEW FINDINGS — review each and record it in .semgrep/reviewed-findings.json, or fix it');
  else if (v.verdict === 'CLEAN') console.log('semgrep-gate: CLEAN — complete scan, every finding individually reviewed, no partial parse');
  else {
    const msg = `semgrep-gate: NO NEW FINDINGS — NOT CLEAN: ${v.triagedCount} pattern-triaged finding(s) are not individually reviewed and ${v.partials.length} reviewed partial parse(s) leave a coverage gap`;
    console.log(process.env.GITHUB_ACTIONS ? '::warning::' + msg : msg);
  }
  return v.exit;
}

function selftest() {
  const file = 'src/a.js';
  const src = ['el.innerHTML = x;', 'other();', 'el.innerHTML = x;', 'el.innerHTML = y;'];
  const linesOf = (p) => (p === file ? src : p === 'wf.yml' ? ['run: ok', 'run: ${{ x }}'] : null);
  const res = (line, rule = 'rules.r1') => ({ check_id: rule, path: file, start: { line }, end: { line }, extra: { severity: 'WARNING' } });
  const fpX = fingerprintOf('r1', file, src, 1, 1);
  const fpY = fingerprintOf('r1', file, src, 4, 4);
  const base = { paths: { scanned: [file] }, errors: [] };
  const rec = (fp, status, occurrences) => ({ fingerprint: fp, rule: 'r1', path: file, status, occurrences });
  const partialErr = { type: ['PartialParsing', [{ start: { line: 2 } }]], path: 'wf.yml', message: "in rule 'rules.p1'" };
  const partialRec = { rule: 'p1', path: 'wf.yml', lines: [2], snippetSha256: crypto.createHash('sha256').update('run: ${{ x }}').digest('hex') };
  const cases = [
    ['all individually reviewed => CLEAN', { tracked: [file], data: { ...base, results: [res(1), res(3)] }, reviewed: { findings: [rec(fpX, 'reviewed', 2)] } }, 0, 'CLEAN'],
    ['a triaged finding remains => NOT CLEAN (exit 0)', { tracked: [file], data: { ...base, results: [res(1), res(3), res(4)] }, reviewed: { findings: [rec(fpX, 'reviewed', 2), rec(fpY, 'triaged', 1)] } }, 0, 'NO NEW FINDINGS — NOT CLEAN'],
    ['a reviewed partial parse remains => NOT CLEAN', { tracked: [file, 'wf.yml'], data: { paths: { scanned: [file, 'wf.yml'] }, errors: [partialErr], results: [res(1), res(3)] }, reviewed: { findings: [rec(fpX, 'reviewed', 2)], knownPartialParses: [partialRec] } }, 0, 'NO NEW FINDINGS — NOT CLEAN'],
    ['partial parse with changed snippet => INCOMPLETE', { tracked: [file, 'wf.yml'], data: { paths: { scanned: [file, 'wf.yml'] }, errors: [partialErr], results: [] }, reviewed: { findings: [], knownPartialParses: [{ ...partialRec, snippetSha256: '0'.repeat(64) }] } }, 3, 'INCOMPLETE'],
    ['additional occurrence of a recorded fingerprint => NEW', { tracked: [file], data: { ...base, results: [res(1), res(3)] }, reviewed: { findings: [rec(fpX, 'reviewed', 1)] } }, 1, 'NEW FINDINGS'],
    ['record without occurrences counts as one => NEW on a second copy', { tracked: [file], data: { ...base, results: [res(1), res(3)] }, reviewed: { findings: [{ fingerprint: fpX, rule: 'r1', path: file, status: 'reviewed' }] } }, 1, 'NEW FINDINGS'],
    ['unknown fingerprint => NEW', { tracked: [file], data: { ...base, results: [res(4)] }, reviewed: { findings: [rec(fpX, 'reviewed', 2)] } }, 1, 'NEW FINDINGS'],
    ['same rule, same text, different rule id => NEW', { tracked: [file], data: { ...base, results: [res(1, 'rules.r2')] }, reviewed: { findings: [rec(fpX, 'reviewed', 2)] } }, 1, 'NEW FINDINGS'],
    ['fewer occurrences than recorded => still passes, reported RESOLVED?', { tracked: [file], data: { ...base, results: [res(1)] }, reviewed: { findings: [rec(fpX, 'reviewed', 2)] } }, 0, 'CLEAN'],
    ['unscanned tracked file => INCOMPLETE', { tracked: [file, 'src/b.js'], data: { ...base, results: [] }, reviewed: { findings: [] } }, 3, 'INCOMPLETE'],
    ['timeout error => INCOMPLETE', { tracked: [file], data: { ...base, errors: [{ type: 'Timeout', path: file, message: "in rule 'rules.r1'" }], results: [] }, reviewed: { findings: [] } }, 3, 'INCOMPLETE'],
    ['nothing tracked => INCOMPLETE', { tracked: [], data: { ...base, results: [] }, reviewed: { findings: [] } }, 3, 'INCOMPLETE'],
    ['finding in an unreadable file => INCOMPLETE', { tracked: [file], data: { ...base, results: [{ ...res(1), path: 'gone.js' }] }, reviewed: { findings: [] } }, 3, 'INCOMPLETE'],
  ];
  let bad = 0;
  for (const [name, input, wantExit, wantVerdict] of cases) {
    const v = evaluate({ ...input, linesOf });
    const ok = v.exit === wantExit && v.verdict === wantVerdict;
    if (!ok) { bad++; console.error('SELFTEST FAIL: ' + name + ' => exit ' + v.exit + ' ' + v.verdict); }
  }
  let dupThrows = false;
  try { evaluate({ tracked: [file], data: { ...base, results: [] }, reviewed: { findings: [rec(fpX, 'reviewed', 1), rec(fpX, 'reviewed', 1)] }, linesOf }); } catch (e) { dupThrows = true; }
  if (!dupThrows) { bad++; console.error('SELFTEST FAIL: duplicate record must be refused'); }
  // Output safety: free text from a Semgrep result (which can quote rule definitions) is never printed.
  const MARK = 'ZQX-MARKER-' + crypto.randomBytes(4).toString('hex');
  const extraCases = [];
  { const v = evaluate({ tracked: [file], linesOf, reviewed: { findings: [] }, data: { ...base, results: [{ ...res(1), extra: { severity: MARK, lines: MARK, message: MARK } }],
      errors: [{ type: 'Rule parse error: ' + MARK, path: '/runner/temp/semgrep/rules/' + MARK + '.yaml', message: "in rule 'rules." + MARK + " x' " + MARK, rule_id: MARK }] } });
    const text = report(v).join('\n') + summaryLines(v).join('\n');
    extraCases.push(['scanner error and finding free text (marker) withheld from report and summary', v.exit === 3 && !/zqx-marker/i.test(text)]); }
  for (const [name, data] of [['result that is not an object', 'x' + MARK], ['results not a list', { results: MARK }],
    ['result entry with free-text rule id', { ...base, results: [{ ...res(1), check_id: 'rules.' + MARK + ' pattern: x' }] }], ['result entry without lines', { ...base, results: [{ check_id: 'rules.r1', path: MARK }] }]]) {
    let ok = false; try { evaluate({ tracked: [file], linesOf, reviewed: { findings: [] }, data }); } catch (e) { ok = e instanceof Malformed && !e.message.includes(MARK); }
    extraCases.push(['malformed result (' + name + ') => refused with fixed text', ok]); }
  // The command path: unparsable or malformed result files exit 3 and print no part of the content.
  { const os = require('os'); const { spawnSync } = require('child_process'); const t = fs.mkdtempSync(path.join(os.tmpdir(), 'tamos-gate-selftest-'));
    for (const [name, body] of [['invalid JSON', '{"results": [ ' + MARK + ' rules: - id: x'], ['valid JSON, malformed entry', JSON.stringify({ results: [{ check_id: 'rules.' + MARK + ' x', path: 'a', start: { line: 1 }, end: { line: 1 } }], errors: [], paths: { scanned: [] } })]]) {
      const f = path.join(t, 'r.json'); fs.writeFileSync(f, body); const sum = path.join(t, 'summary.md'); fs.writeFileSync(sum, '');
      const r = spawnSync(process.execPath, [__filename, f], { encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'true', GITHUB_STEP_SUMMARY: sum } });
      extraCases.push(['command path: ' + name + ' => exit 3 INCOMPLETE, marker absent from stdout, stderr and summary',
        r.status === 3 && /INCOMPLETE/.test(r.stderr) && ![r.stdout, r.stderr, fs.readFileSync(sum, 'utf8')].some((x) => /zqx-marker/i.test(x))]); }
    fs.rmSync(t, { recursive: true, force: true }); }
  for (const [name, ok] of extraCases) if (!ok) { bad++; console.error('SELFTEST FAIL: ' + name); }
  const total = cases.length + 1 + extraCases.length;
  console.log('semgrep-gate selftest: ' + (total - bad) + '/' + total + ' passed');
  return bad ? 1 : 0;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { evaluate, fingerprintOf, ruleId };

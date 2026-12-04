'use strict';
/*
 * check-vendored-inventory.js — R-2 vendored dependency inventory guard (offline).
 * ----------------------------------------------------------------------------------
 * Dependabot cannot see vendored files, so tools/security/vendored-inventory.json is the single record of every
 * third-party file under vendor/ and assets/fonts/. This guard, run by tools/verify-build.js, proves that:
 *   - every vendored file is listed, and every listed file exists with exactly the recorded SHA-256;
 *   - every entry names a licence and an upstream, and every open advisory records its reachability per
 *     distribution, an interim control and a planned fix (an open advisory is never silently accepted);
 *   - SheetJS stays unreachable in the SESSION package: no shipped SESSION module references XLSX or a
 *     browser file-reading surface (file input, FileReader, file picker, drop/paste of files).
 * It makes no network request; tools/security/watchlist-check.js does the online advisory comparison.
 *
 * Usage:  node tools/security/check-vendored-inventory.js      (standalone; non-zero on any failure)
 *         require('./security/check-vendored-inventory.js').verify(root, check)   (from verify-build)
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const VENDORED_ROOTS = ['vendor', path.join('assets', 'fonts')];
const SESSION_FILE_SURFACE = [
  [/\bXLSX\b/, 'references XLSX'],
  [/type\s*=\s*["']?file\b/i, 'renders a file input'],
  [/\bFileReader\b/, 'uses FileReader'],
  [/\bshowOpenFilePicker\b/, 'uses the file picker API'],
  [/\.readAsArrayBuffer\b|\.readAsBinaryString\b/, 'reads a file'],
  [/dataTransfer\s*\.\s*files|clipboardData\s*\.\s*files/, 'reads dropped or pasted files'],
];

function walk(root, rel) {
  const abs = path.join(root, rel);
  if (!fs.existsSync(abs)) return [];
  return fs.readdirSync(abs, { withFileTypes: true }).flatMap((d) => {
    const r = path.join(rel, d.name);
    return d.isDirectory() ? walk(root, r) : [r.split(path.sep).join('/')];
  });
}

function verify(root, check) {
  const inv = JSON.parse(fs.readFileSync(path.join(root, 'tools', 'security', 'vendored-inventory.json'), 'utf8'));
  check(inv.format === 'tamos-vendored-inventory/1' && Array.isArray(inv.entries) && inv.entries.length > 0,
    'R-2: vendored inventory is well-formed');
  check(/^\d{4}-\d{2}-\d{2}$/.test(inv.reviewed || '') && /^\d{4}-\d{2}-\d{2}$/.test(inv.nextReview || '')
    && inv.nextReview > inv.reviewed, 'R-2: vendored inventory records a review date and a later next-review date');
  const listed = new Map();
  for (const e of inv.entries) {
    check(typeof e.licence === 'string' && e.licence.length > 0 && typeof e.upstream === 'string' && e.upstream.length > 0,
      `R-2: inventory entry ${e.id} names a licence and an upstream`);
    for (const f of e.files || []) {
      check(!listed.has(f.path), `R-2: ${f.path} is listed once`);
      listed.set(f.path, f.sha256);
    }
    for (const a of e.advisories || []) {
      if (a.status !== 'open') continue;
      check(a.reachability && typeof a.reachability.SESSION === 'string' && typeof a.reachability.LOCAL === 'string'
        && typeof a.interimControl === 'string' && typeof a.plannedFix === 'string',
        `R-2: open advisory ${a.id} (${e.id}) records reachability per distribution, an interim control and a planned fix`);
    }
  }
  const present = VENDORED_ROOTS.flatMap((r) => walk(root, r));
  const unlisted = present.filter((p) => !listed.has(p));
  check(unlisted.length === 0, 'R-2: every vendored file is in the inventory'
    + (unlisted.length ? ' (unlisted: ' + unlisted.join(', ') + ')' : ''));
  const bad = [];
  for (const [p, sha] of listed) {
    const abs = path.join(root, p);
    if (!fs.existsSync(abs)) { bad.push(p + ' missing'); continue; }
    const got = crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex');
    if (got !== sha) bad.push(p + ' digest ' + got.slice(0, 12));
  }
  check(bad.length === 0, 'R-2: every inventoried vendored file exists with its recorded SHA-256'
    + (bad.length ? ' (' + bad.join('; ') + ')' : ''));
  // SheetJS reachability guard: the shipped SESSION package must not gain a path to XLSX.read.
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'dist', 'package-manifest.json'), 'utf8'));
  const shipped = manifest.files.map((f) => (typeof f === 'string' ? f : f.path))
    .filter((p) => /\.(js|html)$/.test(p) && !p.startsWith('vendor/'));
  const hits = [];
  for (const p of shipped) {
    const src = fs.readFileSync(path.join(root, p), 'utf8')
      .replace(/<!--[\s\S]*?-->/g, '').replace(/<script\s+src="vendor\/sheetjs\/[^"]+"[^>]*><\/script>/g, '');
    for (const [re, what] of SESSION_FILE_SURFACE) if (re.test(src)) hits.push(p + ' ' + what);
  }
  check(shipped.length > 0 && hits.length === 0,
    'R-2: SheetJS stays unreachable in the SESSION package (no shipped module references XLSX or reads a user file)'
    + (hits.length ? ' (' + hits.join('; ') + ')' : ''));
}

module.exports = { verify };

if (require.main === module) {
  let failed = 0;
  verify(path.resolve(__dirname, '..', '..'), (ok, label) => {
    console.log((ok ? '  [PASS] ' : '  [FAIL] ') + label);
    if (!ok) failed++;
  });
  if (failed) { console.error(`check-vendored-inventory: ${failed} failure(s)`); process.exit(1); }
  console.log('check-vendored-inventory: OK');
}

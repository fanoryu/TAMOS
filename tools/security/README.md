# `tools/security/` — Zero-cost security controls for the private repository

`fanoryu/TAMOS` is a private repository on GitHub Free. GitHub Free offers a private repository no code
scanning, no secret scanning, no push protection, no rulesets or branch protection and no Private
Vulnerability Reporting. Dependabot alerts and security updates are enabled. The tools below are the
compensating controls. They are free, pinned and local-first. None of them sends source code or
findings to a third party.

| File | Purpose |
|---|---|
| [`tool-pins.json`](tool-pins.json) | The pinned scanner versions with the SHA-256 of each Gitleaks release archive and executable (Linux, Windows, macOS arm64), plus the Semgrep version and a pointer to the rules lock |
| [`semgrep-rules.lock.json`](semgrep-rules.lock.json) | The Semgrep rules the scan uses: one upstream commit and the exact 83-file inventory (path, git blob id, size, SHA-256). Hashes only — the rules themselves are licensed for internal use and are not stored here |
| [`fetch-semgrep-rules.js`](fetch-semgrep-rules.js) | Downloads the locked commit at run time into a directory outside the working tree (bare fetch, isolated Git config, no checkout, bounded timeouts) and verifies every file. Any mismatch, missing or extra file, symlink, unsafe path or failed download exits **3** and leaves no rule directory. `--selftest` runs its offline regression tests |
| [`semgrep-requirements.txt`](semgrep-requirements.txt) | Hash-locked Semgrep CE install for the CI runner (Python 3.12, manylinux). CI installs it with `pip --require-hashes --only-binary=:all:` |
| [`semgrep-gate.js`](semgrep-gate.js) | Turns a Semgrep JSON result into a redacted verdict. **3** means INCOMPLETE: a scanner error, a timeout, a parse error, an unscanned in-scope file or unusable input; it is never reported as clean. **1** means a new finding, or another copy of an already-recorded pattern (each record carries its occurrence count). **0** with **CLEAN** only when every finding was individually reviewed and no partial parse remains; **0** with **NO NEW FINDINGS — NOT CLEAN** (a warning) while pattern-triaged findings or reviewed partial parses remain. `--selftest` runs its regression tests |
| [`check-vendored-inventory.js`](check-vendored-inventory.js) | Checks every file under `vendor/` and `assets/fonts/` against [`vendored-inventory.json`](vendored-inventory.json), which records its SHA-256, licence, upstream and open advisories. It also proves that no SESSION-package code can reach the vendored spreadsheet parser. Also run by `verify-build.js` |
| [`watchlist-check.js`](watchlist-check.js) | Online. Asks the GitHub Advisory Database about each inventoried package version and fails on any advisory not already recorded. Runs in the weekly full scan |
| [`hook-pre-commit.js`](hook-pre-commit.js) | Local pre-commit secret scan (see below) |
| [`hook-pre-push.js`](hook-pre-push.js) | Local push guard (see below) |
| [`verify-hooks-runtime.js`](verify-hooks-runtime.js) | Tests both hooks in a disposable temporary repository with a bare remote. It never touches this repository's refs |

Configuration outside this folder:
- [`.gitleaks.toml`](../../.gitleaks.toml): the default rules plus five narrow exceptions, each needing an exact rule, path and value.
- [`.semgrep/`](../../.semgrep/): scope; reviewed findings; licence and notice (the rules are fetched, not stored).
- [`.semgrepignore`](../../.semgrepignore): explicit, so `server/tests/` and `tools/` are scanned.
- [`.github/workflows/security.yml`](../../.github/workflows/security.yml): the CI scan.

## CI: `security.yml` (advisory for two weeks)

- **When it runs:** on every pull request to `main`, plus a weekly full scan (Monday 02:00 UTC) and on manual dispatch.
- **Permissions:** `contents: read` only. Nothing is uploaded: no SARIF and no artifacts.
- **Gitleaks:**
  - Scans the PR's commits, or the full history on a full scan, and also the working tree.
  - Output is redacted.
  - An exit code other than 0 or 1 is INCOMPLETE and fails the job.
- **Semgrep CE:**
  - Uses only the rules `fetch-semgrep-rules.js` downloaded and verified into the runner's temp directory; if that step fails, no scan runs.
  - Runs with `--metrics=off`, no version check, no login, no registry, and no timeouts or size limits.
  - It is skipped on a PR that changes no `.js`, `.php` or `.yml` file and no scan configuration. The reason is written to the job summary, and the weekly full scan still covers every file.
- **Inventory and watchlist:** the inventory check runs every time. The advisory watchlist runs on full scans.

For the first two weeks the job is advisory: it reports, but it is not part of the procedural "green CI
before merge" rule. Making it required needs a separate Owner GO.

## Local hooks

Install once per clone with `node tools/install-hooks.js`. It sets `core.hooksPath=.githooks` for this repository only.

| Hook | Does |
|---|---|
| `commit-msg` | Owner-only authorship ([`check-commit-attribution.js`](../check-commit-attribution.js)), unchanged |
| `pre-commit` | Scans the staged changes with the pinned Gitleaks. The scanner path comes from the `TAMOS_GITLEAKS` environment variable or `git config tamos.gitleaksPath <path>`. It refuses the commit when the scanner is missing, its SHA-256 or version does not match `tool-pins.json`, it reports a possible secret, or it fails, errors, is killed or times out. There is no override variable |
| `pre-push` | Always refuses: a push to `refs/heads/main`, any branch or tag deletion, a non-fast-forward branch update and any update of an existing tag. A new tag is allowed only when `TAMOS_NEW_TAG_GO` equals that exact tag, the tag is an annotated `vMAJOR.MINOR.PATCH` and its commit is already on `origin/main`. No generic override exists |

Run `node tools/security/verify-hooks-runtime.js` with `TAMOS_GITLEAKS` set to prove both hooks in a
disposable repository. It needs the pinned scanner; without it the script reports NOT RUN and exits 2.

### What the hooks cannot do (bypass limitations)

Client-side hooks are a convenience guard, not an enforcement boundary:

- **They can be bypassed locally.** `git commit --no-verify` and `git push --no-verify` skip them, and so does `git -c core.hooksPath=…`, removing `core.hooksPath`, or deleting `.githooks/`.
- **They only run where they are installed.** A fresh clone, another machine, the GitHub web editor, the GitHub API and `gh` commands that change refs on the server run no local hook.
- **GitHub Free cannot enforce them.** It has no branch protection, rulesets or push protection for a private repository. A direct push to `main` or a tag move is therefore stopped only by these hooks and by procedure: Owner GO, green CI on the exact head, and `gh pr merge --merge --match-head-commit`.
- **The secret scan has limits.** It sees only staged content and only what the default Gitleaks rules recognise. It is not a guarantee that no secret was committed. The CI scan and the weekly full-history scan are the second layer.

## Updating a pin

Dependabot watches `semgrep-requirements.txt` for **security updates only**. Version-update PRs are off
(`open-pull-requests-limit: 0` in `.github/dependabot.yml`), and alerts stay on. Never merge a
Dependabot PR for this file as it stands. A single-package bump can break Semgrep's own exact pins: Semgrep
1.188.0 requires `mcp==1.29.0` and `wcmatch~=8.3`. Assess the alert first, then fix it by
regenerating the whole file for a Semgrep release whose pins allow the patched version.

To scan locally: `node tools/security/fetch-semgrep-rules.js --dest <absolute path outside the clone ending in /rules>`, then
`semgrep scan --config <that path> …` with the flags from `security.yml`, then `node tools/security/semgrep-gate.js <result.json>`.

Change a version or digest only after verifying the new release from its official source. Record the
new SHA-256 in `tool-pins.json` or `vendored-inventory.json`, regenerate `semgrep-requirements.txt`
with `--generate-hashes`, and run the verifier. Each pin update is a reviewed change, like any other.

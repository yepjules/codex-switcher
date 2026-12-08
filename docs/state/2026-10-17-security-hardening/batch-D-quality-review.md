# Batch D (Tasks 8-10) code-quality review, 868133e..266c8d9

Verdict: Spec compliance PASS. Quality PASS (no Critical, no Important; 3 Minor).

## Named checks

- CSP (src-tauri/tauri.conf.json:~26): string is byte-identical to spec §3.7 (docs/superpowers/specs/...design.md:196). devCsp null, freezePrototype true, other keys untouched. PASS.
- process.rs open_windows_shortcut (~1330-1344): absolute SystemRoot explorer path with C:\Windows fallback, fully-qualified PathBuf, creation_flags(CREATE_NO_WINDOW), spawn().is_ok(), no command_succeeds, comment explains explorer exit code 1. Matches brief. Command/creation_flags were already used by the old body, so imports are present. PASS (Windows not compiled locally; CI platform-check covers it).
- Workflows, all PASS:
  - Every `uses:` in all 4 workflows is pinned to a 40-hex SHA with a version comment (my grep for non-conforming lines returned nothing).
  - Every `${{` in build.yml is on runs-on, with, env or matrix lines. None is inside a run block. The other workflows' hits are concurrency, name, runs-on and env.
  - Determine tag: INPUT_VERSION, REF_NAME and EVENT_NAME come in via env, the regex is the exact spec string, the tag is written to "$GITHUB_OUTPUT". Release-note step has its own EVENT_NAME env, `delim="EOF_$(openssl rand -hex 16)"`, and the private-fork comment.
  - Top-level `permissions: {}` and release job `contents: write`. Checkout has `persist-credentials: false` with an explanatory comment.
  - tauri-action still gets GITHUB_TOKEN via env. The two TAURI_SIGNING_* secrets and the `with:` keys are unchanged.
  - `--frozen-lockfile` in build.yml:71 and pull-request-validation.yml:31. `version: 9` is gone from both workflows that had it.
  - dependabot.yml matches the brief.
  - The other 3 workflows already had `permissions: contents: read`.
- pnpm: `packageManager: pnpm@10.34.7` honors `allowBuilds`.
  - I verified offline in the npx cache. pnpm 10.34.7 dist/pnpm.cjs has allowBuilds handling (settings rename around lines 18293-18357, manifest handling around line 126125).
  - pnpm 9.15.9 has no `allowBuilds` string at all, so the old pin really did ignore it. Spec §6 risk-2 fallback (onlyBuiltDependencies) is therefore correctly NOT applied.
  - The report's rejection of 11.x and 12.14.0 (frozen install fails with "Cannot update packageManagerDependencies" and rewrites the lockfile) is plausible and consistent with the brief's "lockfile unchanged" criterion.
  - Lockfile is `lockfileVersion: '9.0'`, which pnpm 10 reads. The report says frozen install passes and the lockfile is clean. I did not re-run installs, per the task constraints.
- README: covers every §3.10 item.
  - Covered: token URL, secret warning, history caveat, CODEX_SWITCHER_WEB_TOKEN (>=32 chars, >=8 distinct), cleartext HTTP with tailscale serve / ssh -L, slim export unavailable in web mode, new Backups section (>=12 chars, v1 imports with blank passphrase, public-key caveat, re-export and delete advice).
  - I checked the claim "extra reminder when bound to 0.0.0.0" against src-tauri/src/web.rs:209-213. It exists and is accurate.
  - No real token and no legacy constant. The example uses the `<token>` placeholder.

## Findings

### Critical
None.

### Important
None.

### Minor
1. CSP runtime behavior is unverified (src-tauri/tauri.conf.json csp). Tauri injects nonces and hashes into script-src and style-src. A nonce in style-src makes `'unsafe-inline'` ignored for `<style>` elements and raw style attributes. React `el.style.x` CSSOM writes are unaffected, but any `setAttribute('style', ...)` or third-party lib using it would be blocked. The report already defers the manual CSP check in the real app to a PR note (spec §6 risk 1). Make sure that note is actually in the PR and covers both the main window and the tray popup.
2. persist-credentials is not set to false on checkouts in pull-request-validation.yml (lines 17, 43, 80), linux-startup-tests.yml (line 15) and updater-tests.yml (line 15). The brief only requires it for build.yml, so this is not a deviation. They are read-only jobs with `contents: read`, so exposure is low. Adding the setting is a cheap consistency win if you want it.
3. updater-tests.yml:20 runs `npm run test:updater` in a repo that now declares `packageManager: pnpm@...`. This works today unless corepack is enabled on the runner, in which case npm would be rejected. Low risk, since setup-node doesn't enable corepack by default. Also, dependabot covers only github-actions, so the packageManager pin has no automated bump (as spec'd).

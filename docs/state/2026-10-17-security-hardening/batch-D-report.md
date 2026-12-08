# Batch D report (Tasks 8-10)

Commits: 83a95b6 (T8), 05aa7c9 (T9), see `git log` for T10 (docs).

## Task 8
- tauri.conf.json: csp = exact §3.7 string, devCsp null, freezePrototype true.
- process.rs `open_windows_shortcut`: absolute %SystemRoot%\explorer.exe (fallback C:\Windows), CREATE_NO_WINDOW, `spawn().is_ok()`, comment on why exit code ignored.
- Verification: `pnpm build` ok; dist/index.html and dist/tray.html each contain exactly one `<script type="module" crossorigin src=...>`; `grep '<script>' dist/*.html` empty. `cargo build` (src-tauri) Finished (conf schema validated).
- Windows: rustup not installed locally -> "Windows not compiled locally"; CI platform-check (windows-latest cargo check) covers it.
- Manual CSP runtime check in the real app remains a PR note (spec §6 risk 1).

## Task 9
SHA table (gh api .../commits/<ref>):
| action | ref | sha |
|---|---|---|
| actions/checkout | v4 | 11d5960a326750d5838078e36cf38b85af677262 |
| actions/checkout | v5 | fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 |
| actions/setup-node | v4 | 49933ea5288caeca8642d1e84afbd3f7d6820020 |
| actions/setup-node | v7 | 949feb2413d6458794dcd2491c4babbbce0c15c1 |
| pnpm/action-setup | v4 | b906affcce14559ad1aafd4ab0e942779e9f58b1 |
| dtolnay/rust-toolchain | stable | b725eda525362e7cf34af9a7243cac1e3f01a7ec |
| tauri-apps/tauri-action | v0 | 84b9d35b5fc46c1e45415bdb6144030364f7ebc5 |
(setup-node v7 resolved; no substitution.)

- build.yml: `permissions: {}` top-level, job `contents: write`; checkout `persist-credentials: false` + private-fork comment in release-note step; Determine tag uses env INPUT_VERSION/REF_NAME/EVENT_NAME, regex validation, writes to $GITHUB_OUTPUT; release-note step has its own EVENT_NAME env and `delim="EOF_$(openssl rand -hex 16)"`; `pnpm install --frozen-lockfile`.
- `version: 9` removed from pnpm/action-setup in build.yml and pull-request-validation.yml. Other workflows already had `permissions: contents: read`.
- dependabot.yml added (github-actions, "/", weekly).
- tests/updaterToolchain.test.ts does not assert workflow contents; unchanged.
- Verification: YAML parse of all workflows + dependabot OK; python check for any `uses:` not followed by a 40-hex SHA -> []; `version: 9` in workflows -> none.
- `${{ }}` evidence: build.yml hits are lines 41 (runs-on), 62 (with), 77-79,93-95,117-119 (env), 121-123,130 (with); an indentation-aware scan of every `run:` block found no `${{` -> [].
- pnpm decision: packageManager = pnpm@10.34.7 (primary branch, no onlyBuiltDependencies fallback). Evidence: a control copy without allowBuilds under 10.34.7 reports "Ignored build scripts: esbuild"; with allowBuilds no warning (honored). `pnpm install --frozen-lockfile` succeeds and `git status pnpm-lock.yaml` is clean. Rejected 12.14.0 (and 11.x line): with `packageManager` set it fails frozen install ("Cannot update packageManagerDependencies") and, when run, rewrote pnpm-lock.yaml with +158 lines (reverted).
- `pnpm test:updater`: 8 pass, 0 fail.
- Note: local pnpm on this machine is 12.4.2; with packageManager 10.34.7 it uses the pinned version (verified output "pnpm v10.34.7").

## Task 10
README: feature bullet "(full backups are passphrase-protected)"; LAN section updated (token URL form, secret warning, history caveat - confirmed src/lib/platform.ts replaceState strips it, CODEX_SWITCHER_WEB_TOKEN >=32 chars/>=8 distinct, cleartext HTTP + tailscale serve / ssh -L, slim export unavailable); new `## Backups` section (>=12 char passphrase, v1 imports with blank passphrase, public-key caveat, re-export and delete advice). No real token or legacy constant included.

## Files changed
src-tauri/tauri.conf.json, src-tauri/src/commands/process.rs, .github/workflows/{build,pull-request-validation,linux-startup-tests,updater-tests}.yml, .github/dependabot.yml (new), package.json, README.md.

## Self-review / concerns
- Rust gates not re-run beyond `cargo build` (changes are config + cfg(windows) code).
- Windows branch uncompiled locally.
- tauri-action/other jobs still carry no persist-credentials:false in non-release workflows (not required).
- updater-tests runs `npm run test:updater` without pnpm; unaffected by packageManager.

# Fix round 1 (D1-D4)
- D1: moved tray.html inline `<style>` (html/body/#root height/margin/transparent) verbatim to src/tray.css, imported from src/tray-main.tsx. After `pnpm build`: `grep -c '<style' dist/tray.html dist/index.html` -> 0 and 0; dist/tray.html links /assets/tray-ByGySsN1.css which contains the rule (also links App-*.css).
- D2: tag regex now `^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$`. Local bash check: v1.2.3 ACCEPT, v1.2.3-beta.1 ACCEPT, v1.2.3-.. REJECT, v1.2.3-.x REJECT, v1.2 REJECT.
- D3: `persist-credentials: false` on all 4 checkouts in pull-request-validation, linux-startup-tests, updater-tests. None of these workflows pushes or fetches with credentials (the PR rustfmt step only runs local `git diff` on a fetch-depth 0 checkout).
- D4: git rm of src-tauri/vendor/tiny_http-0.12.0/.github, .gitignore, .gitattributes. `cargo build` Finished.
- Gates: pnpm build ok; tests/*.test.ts 32 tests, 31 pass, 0 fail (1 skipped); pnpm test:updater 8/8; workflow YAML parses; cargo build ok.

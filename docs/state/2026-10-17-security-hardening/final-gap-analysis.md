# Final gap analysis + whole-branch review — security-hardening (c357686..2fe876e)

Reviewer: final pre-PR reviewer (read-only). Date: 2026-10-17.
Inputs: spec `docs/superpowers/specs/2026-10-17-security-hardening-design.md`, plan, audit `docs/security/2026-10-16-security-audit.md`, ledger `progress.md`, worktree HEAD 2fe876e.

## Fresh evidence gathered in this review

| Check | Command / method | Result |
|---|---|---|
| Vendored tiny_http vs crates.io | `diff -r ~/.cargo/registry/.../tiny_http-0.12.0 src-tauri/vendor/tiny_http-0.12.0` | Only `src/lib.rs` (+`#![allow(warnings, clippy::all)]`) and `src/util/equal_reader.rs` (`Drop` rewrite) differ. Removed: `.github`, `.gitignore`, `.gitattributes`, `Cargo.lock`, `benches`, `examples`, `tests`, `.cargo*`. LICENSE-MIT/APACHE kept. `Cargo.toml` identical. |
| Action SHAs | `gh api repos/<o>/<r>/commits/<sha>` + tags | checkout `11d5960a` = v4.4.0, `fbc6f399` = v5.1.0; setup-node `49933ea5` = v4.4.0, `949feb24` = v7.1.0; pnpm/action-setup `b906affc` = v4.3.0; rust-toolchain `b725eda5` = "toolchain: stable"; tauri-action `84b9d35b` = v0.6.2. All real, all match their comment's major. |
| dist inline content | grep `dist/*.html` | 0 `<style>`, 0 inline `<script>` in both pages; tray loads `tray-*.css` externally. |
| **Live DoS probe** | Ran built `src-tauri/target/debug/codex-web` (HOME=scratch, 127.0.0.1:38917). Sent `POST /api/invoke/list_accounts` with `Content-Length: 5000`, no auth, no body, socket held open 8 s; then `curl /api/health`. | First request got `401`. **Health check timed out (no response) while the idle socket stayed open**; returned `200` only after the attacker closed it. See finding I-1. |

## Part A — Gap analysis

Legend: I = IMPLEMENTED, P = PARTIAL, M = MISSING, D = DIVERGES.

### §1 Success criteria

| ID | Status | Evidence |
|---|---|---|
| SC1 | I | `web.rs:238-242` authorize before any body read / dispatch; tests `authorize_requires_token`, `authorize_checks_token_first`, `huge_content_length_does_not_crash_server` (401 over socket). |
| SC2 | I | `web.rs:121-153`; tests `authorize_checks_origin_against_host` (foreign, null, no Host), `authorize_requires_json_content_type`, `authorize_checks_token_first`. DNS rebinding defeated by token (sessionStorage is per-origin). |
| SC3 | I | No match arms in `dispatch_command` (`web.rs:293-371`); test `removed_and_unknown_commands_are_404`. |
| SC4 | I | `account.rs:621-727`; tests `v2_round_trip`, `v2_wrong_passphrase_fails`, `v2_missing_passphrase_fails`, `v1_legacy_still_imports`. |
| SC5 | I | `secure_fs.rs:72-137`; `storage.rs:125-160`, `switcher.rs` `switch_to_account`, `account.rs:765`; startup `harden_config_permissions` (`storage.rs:182`, called `lib.rs:32`, `web.rs:194`). Tests `writes_file_with_0600_and_no_temp_left`, `ensure_private_dir_tightens_existing_0755`, `harden_config_permissions_tightens_existing_install`, `save_tightens_existing_dir_and_file`. |
| SC6 | I | `storage.rs:142-177`; test `concurrent_mutations_do_not_lose_writes` (16 threads). In-process only (documented non-goal). |
| SC7 | I | `oauth_server.rs` `classify_callback` + `HandleResult::Continue` on Ignore; 7 tests in `oauth_server::tests`. |
| SC8 | **P** | Timeouts: `api/http.rs`, no `Client::new()`. Body cap: `web.rs:155-172`, test `body_limit_enforced`. Crash fixed (vendored `EqualReader::drop`). **But "every request gets a response" fails**: one unauthenticated request with a small Content-Length and no body freezes the single handler thread indefinitely (I-1). |
| SC9 | **P** | CSP in `tauri.conf.json:24-26` matches spec byte-for-byte; web CSP `web.rs:89`; `static_headers_present`, `error_responses_carry_security_headers`; dist clean. "App still renders and works" is build-verified only; the runtime check required by spec §6.1 / plan T11 step 4.5 has not been recorded (no PR body yet). |
| SC10 | I | `build.yml` env passthrough, regex, random delimiter, `persist-credentials: false`, all `uses:` SHA-pinned, `dependabot.yml`, `packageManager: pnpm@10.34.7`, `--frozen-lockfile`. Comment format diverges (see §3.8). |
| SC11 | I | `process.rs:1328-1342`; compiled on Windows only by PR CI matrix (`pull-request-validation.yml:76-92`), not locally. |

### §3.1 Web API authentication

| Requirement | Status | Evidence |
|---|---|---|
| 32 random bytes, base64url no pad | I | `web.rs:94-98`; `token_resolution` (len 43, charset). |
| `CODEX_SWITCHER_WEB_TOKEN` ≥32 chars, ≥8 distinct, refuse start | I | `web.rs:99-107`, `codex-web.rs:14-15` (exit 1); `token_length_and_diversity_boundaries`. Charset not restricted — see m-1. |
| Startup prints `Open: http://<host>:<port>/#token=`; 0.0.0.0 reminder; stdout only | I | `web.rs:205-213`. |
| Step 1 bearer, constant-time, 401 `{"error":"unauthorized"}` | I | `web.rs:122-130` (`subtle::ConstantTimeEq`), `respond_error`. |
| Step 2 Origin: null→403, no Host→403, case-insensitive authority match | I | `web.rs:132-141`; `authorize_checks_origin_against_host`. |
| Step 3 Content-Type `application/json*` else 415 | I | `web.rs:143-150`. |
| Step 4 CL > 12 MiB → 413 unread; `.take(MAX+1)` | I | `web.rs:155-172`; `body_limit_enforced` (PanicReader proves no read). |
| Step 5 invalid JSON → 400 | I | `web.rs:174-179`; `json_body_parsing`. |
| Steps 1–3 pure `authorize(headers, token)` | I | `web.rs:121`. |
| `/api/health` + static unauthenticated | I | `web.rs:233-236`, `259-262`. |
| Static CSP / nosniff / no-referrer / DENY | I | `web.rs:181-191`, `serve_file` `:427-438`, also `respond_text` (ledger F2). |
| JSON: nosniff + `Cache-Control: no-store` | I | `web.rs:440-448`. |
| Slim export + `add_account_from_file` → 404 | I | `web.rs:364-368`. |
| Web UI slim-export guard + exact message | I | `App.tsx:1135-1142`. |
| Capture `#token=` → `sessionStorage["codexSwitcherWebToken"]`, strip via `replaceState` | I | `platform.ts:9, 40-73`; tests "storage key matches the spec", "hash is stripped…", in-memory fallback test. |
| `Authorization: Bearer` on every web call | I | `platform.ts:84-86`; "invokeBackend sends the bearer token and maps 401". |
| 401 → exact error string | I | `platform.ts:11-12, 95-101`. |
| `extractTokenFromHash` pure + node tests | I | `platform.ts:14-18`; `tests/webToken.test.ts:15-25`. |
| Bind default `0.0.0.0` | I | `codex-web.rs:9`. |

### §3.2 Passphrase backups

| Requirement | Status | Evidence |
|---|---|---|
| v2 layout `CSWF|02|iter BE|salt16|nonce24|ct` | I | `account.rs:621-659`. |
| PBKDF2-HMAC-SHA256, 600k | I | `account.rs:45, 740-744`. |
| 49-byte header as AAD | I | `account.rs:652, 713`; `v2_header_is_bound_as_aad`, `v2_header_tamper_fails`. |
| Per-version length checks, no panic | I | `account.rs:666-695`; `truncated_inputs_error_without_panic`. |
| Iterations 100k–2M else "header is invalid" | I | `account.rs:699-703`; `v2_iterations_out_of_range_rejected`. |
| ≥12 Unicode scalars, backend + UI `[...p].length` | I | `account.rs:614-619`; `platform.ts:24-26`; `short_passphrase_rejected`, "isValidNewPassphrase counts Unicode scalars". |
| `export_accounts_full_encrypted_file(path, passphrase)` | I | `account.rs:277-286`; registered `lib.rs` handler list. |
| `export_accounts_full_encrypted_bytes(passphrase)` / web `{passphrase}` | I | `account.rs:289-293`; `web.rs:82-85, 341-346`; `short_export_passphrase_is_400`. |
| `import_accounts_full_encrypted_file(path, Option)` | I | `account.rs:319-333`. |
| `import_accounts_full_encrypted_bytes(bytes, Option)` / web `{contentsBase64, passphrase?}` | I | `account.rs:336-349`; `web.rs:74-80, 347-353`; `platform.ts:178-181` sends `contentsBase64` + `passphrase || null`. |
| v1 → `LEGACY_V1_PASSPHRASE` with read-only comment; passphrase ignored | I | `account.rs:53-54, 675-691`. |
| v2 missing/empty → "This backup is passphrase-protected"; wrong → existing msg | I | `account.rs:696-698, 737`. |
| Other versions → "Unsupported encrypted file version" | I | `account.rs:717`. |
| No downgrade path | I | Only `encode_full_v2` exists for writing. |
| Modal export: passphrase + confirm, ≥12, match | I | `BackupPassphraseModal.tsx:29-34`. |
| Modal import: single field + exact hint | I | `BackupPassphraseModal.tsx:110-114`. |
| `type="password"`, `new-password` / `current-password` | I | `BackupPassphraseModal.tsx:71-95`. |
| Passphrase only in component state, cleared on close, never logged | I | `BackupPassphraseModal.tsx:17-25`; `App.tsx:2171-2181`. |
| Follows existing modal pattern | I | Same overlay classes as `SettingsModal.tsx:87`. |
| `exportFullBackupFile(passphrase)` / `importFullBackupFile(passphrase?)` | I | `platform.ts:133-182`. |
| Tauri: passphrase first, dialog second | I | Menu opens modal (`App.tsx:1718-1731`) → `onSubmit` → handler → `save()/open()` → invoke. |

### §3.3 Secure atomic writes

| Requirement | Status | Evidence |
|---|---|---|
| Symlink → canonicalize, write target, keep link (commented) | I | `secure_fs.rs:69-77`; `writes_through_symlink_and_preserves_link`. |
| Parent created 0700 | I | `secure_fs.rs:37-52, 83`; `creates_missing_parent_with_0700`. |
| Temp `.<name>.tmp-<pid>-<16 hex>`, `create_new`, 0600 | I | `secure_fs.rs:90-105`. |
| `write_all` + `sync_all` | I | `secure_fs.rs:106-109`. |
| `rename`; Windows retry ×5 / 50 ms on PermissionDenied or 32 | I | `secure_fs.rs:13-35, 112-120`; 3 `rename_retry_*` tests. |
| Unix best-effort parent fsync | I | `secure_fs.rs:129-135`. |
| Temp removed on error, original intact | I | `secure_fs.rs:124-127`. |
| `ensure_private_dir` tightens existing; only `~/.codex-switcher` | I | `secure_fs.rs:57-66`; called only in `storage.rs:129,150,190`. `switcher.rs` never chmods `~/.codex`. |
| All 4 call sites converted, post-write chmod removed | I | `storage.rs:133,156`; `switcher.rs` diff; `account.rs:765-768`. |
| Acceptance: no secret `fs::write` outside `secure_fs.rs` | I | Only test-code hits (`storage.rs:501,529`, `account.rs:1045`, `secure_fs.rs:208`). |

### §3.4 Store mutation lock

| Requirement | Status | Evidence |
|---|---|---|
| `static STORE_LOCK: Mutex<()>` | I | `storage.rs:142`. |
| `mutate_accounts` holds lock across load→f→save; Err saves nothing | **D** | `storage.rs:167-177` saves **only when the serialized store changed**. Not covered by a ruling; benign (fewer writes, still atomic, still locked). Side effect: an unchanged mutation no longer re-tightens the dir (covered by startup `harden_config_permissions`). Tests `mutate_error_leaves_store_unchanged`, `mutate_without_change_skips_write`. Action: note in spec/PR; no code change. |
| Poison recovered via `into_inner` | I | `storage.rs:168`. |
| All listed load→modify→save sites converted | I | storage.rs 7 fns (`:209-414`), `token_refresh.rs:162`, `account.rs:171, 262, 327, 343`. |
| No re-entrancy, no `.await` in closures | I | Reviewed all closures; `every_converted_mutator_runs_without_deadlock`, `imports_run_under_store_lock_without_deadlock`. |
| Imports: async first, then merge on fresh store | I | `account.rs:244-273, 319-349`. |
| `save_accounts` private; acceptance grep | I | `storage.rs:146` private; only def, `:174`, `#[cfg(test)]` seeder `:204`. |
| Lock ordering AUTH → STORE, never across await | I | `account.rs:152-192`, `token_refresh.rs:44,82`, `oauth.rs:57`; no STORE→AUTH path exists. |

### §3.5 OAuth callback

| Requirement | Status | Evidence |
|---|---|---|
| Bad/missing state → 400 constant "State mismatch", continue (with or without `error`) | I | `classify_callback`; `missing_state_with_code_is_ignored`, `wrong_state_with_error_is_ignored`, `missing_state_with_error_is_ignored`. |
| State OK: error→Fail, code→Exchange, neither→"Missing authorization code" | I | `right_state_with_error_fails`, `right_state_with_code_exchanges`, `right_state_with_empty_code_fails`, `right_state_without_code_or_error_fails`. |
| Pure `classify_callback` | I | `oauth_server.rs` (enum + fn). |
| CSRF/code-injection unchanged | I | State checked first in all branches. |

### §3.6 HTTP timeouts

| Requirement | Status | Evidence |
|---|---|---|
| `http_client()` OnceLock, 10 s connect / 30 s total | I | `api/http.rs:8-17`; `http_client_is_singleton` (timeouts not assertable — deferred minor). |
| All 7 `Client::new()` replaced | I | Diff of `oauth_server.rs`, `usage.rs` ×3, `account_stats.rs` ×2, `token_refresh.rs`. |
| Per-request `.timeout` kept | I | `token_refresh.rs:306`. |
| Acceptance grep | I | No `Client::new()` in `src-tauri/src`. |

### §3.7 Webview CSP

| Requirement | Status | Evidence |
|---|---|---|
| Exact CSP string | I | `tauri.conf.json:24` == spec §3.7. |
| `devCsp: null` | I | `tauri.conf.json:25`. |
| `freezePrototype: true` | I | `tauri.conf.json:26`. |
| No inline `<script>` in bundled pages | I | dist grep (also 0 `<style>` after ruling D-F1 moved tray CSS to `src/tray.css`). |

### §3.8 CI / release

| Requirement | Status | Evidence |
|---|---|---|
| `permissions: {}`; release job `contents: write` only | I | `build.yml:18-23`. |
| `INPUT_VERSION`/`REF_NAME`/`EVENT_NAME` via env | I | `build.yml:76-79`. |
| Tag regex | **D (justified)** | `build.yml:86` uses a stricter regex (no `..`/leading `.` in suffix). Ledger Ruling (Batch D audit, line 76). |
| Random delimiter; `"$EVENT_NAME"` in run | I | `build.yml:91-110`. |
| `persist-credentials: false` | I | All checkouts in all 4 workflows. |
| Private-fork comment | I | `build.yml:100-102`. |
| Every `uses:` pinned to 40-char SHA | I | Verified via `gh api` (see evidence table). |
| `# vX.Y.Z` comment | **D (unjustified, Minor)** | Comments are `# v4`, `# v5`, `# v7`, `# v0`. No ruling. See m-3. |
| rust-toolchain pinned to `stable` head, `# stable` | I | `b725eda5` "toolchain: stable". |
| `dependabot.yml` github-actions weekly | I | `.github/dependabot.yml`. |
| `packageManager` + no `version: 9` | I | `package.json:7`; no `version:` under `pnpm/action-setup`. |
| `pnpm install --frozen-lockfile` everywhere | I | `build.yml:71`, `pull-request-validation.yml:33`; other workflows don't install via pnpm. |

### §3.9 Windows shortcut

| Requirement | Status | Evidence |
|---|---|---|
| Absolute `%SystemRoot%\explorer.exe`, fallback `C:\Windows`, no cmd/PATH | I | `process.rs:1334-1337`. |
| `CREATE_NO_WINDOW`, `spawn().is_ok()` | I | `process.rs:1338-1342`. |
| Not `command_succeeds`, with comment | I | `process.rs:1329-1333`. |

### §3.10 README

| Item | Status | Evidence |
|---|---|---|
| Token URL, secret, history/sync caveat, private window | I | README LAN section. |
| `CODEX_SWITCHER_WEB_TOKEN` | I | README env list. |
| Cleartext + tailscale serve / `ssh -L` | I | README callout. |
| Slim export unavailable in web mode | I | README. |
| Passphrase required (≥12) | I | `## Backups`. |
| Old `.cswf` still import; public key; re-export + delete | I | `## Backups`. |

### §4 Error-handling rows

| Case | Status | Evidence |
|---|---|---|
| No/bad token → 401 JSON | I | `web.rs:127-130`. |
| Foreign / null Origin / Origin w/o Host → 403 | I | `web.rs:132-141`. |
| Wrong content type → 415 | I | `web.rs:149`. |
| Oversized body → 413 | I | `web.rs:160-170`. |
| Invalid JSON → 400 JSON | I | `web.rs:178`. |
| Removed command → 404 JSON | I | `web.rs:288`. |
| v2 no passphrase → user-visible msg | I | `account.rs:698`; surfaced in `App.tsx` toast `Full import failed: …`. |
| Short passphrase (backend + UI) | I | `account.rs:616`; `BackupPassphraseModal.tsx:99-103`. |
| Iterations out of range | I | `account.rs:702`. |
| Atomic write failure | I | `secure_fs.rs:124-127`. |
| Windows rename blocked | I | `secure_fs.rs:112-120`. |
| Stray OAuth callback | I | `classify_callback` Ignore → Continue. |
| Weak env token → refuse start | I | `codex-web.rs:14-15`, `main` exits 1. |

### §5 Tests

| Test group | Status | Evidence |
|---|---|---|
| `web::authorize` (all 9 cases) | I | 4 authorize tests. |
| Body handling (CL, streamed, invalid JSON) | I | `body_limit_enforced`, `json_body_parsing`. |
| Removed commands | I | `removed_and_unknown_commands_are_404`. |
| Static headers | I | `static_headers_present` (+ socket `error_responses_carry_security_headers`). |
| Env token validation | I | `token_resolution`, `token_length_and_diversity_boundaries`. |
| Backups (8 sub-cases) | I | `backup_tests` module (all present, incl. AAD binding). |
| `secure_fs` | I | 8 tests. |
| `mutate_accounts` | I | `concurrent_mutations_do_not_lose_writes`, `mutate_error_leaves_store_unchanged`. |
| `classify_callback` | I | 7 tests. |
| `tests/webToken.test.ts` (present/absent/among/encoded) | I | lines 15-25 (+ 5 more tests). |
| `test:web-token` script | I | `package.json:12`. |
| Build gates | I | Controller T11: cargo 107/0, clippy 34 = baseline, tsc, build, node 31/1 pre-existing skip. |
| Manual smoke recorded in PR | **P** | Executed (ledger: Batch B smoke 401/200/415/404/400 + headers) but the PR body (plan T11 step 4) does not exist yet, so results are not recorded where the spec requires. |

### §6 Risk mitigations

| Risk | Status | Evidence |
|---|---|---|
| 1 CSP breaks rendering | **P** | devCsp null + build/dist inspect done; tray `<style>` nonce trap fixed. Runtime check / PR note pending. |
| 2 pnpm bump | I | `pnpm@10.34.7`, frozen-lockfile clean, lockfile untouched (ledger Batch D). |
| 3 Re-entrancy deadlock | I | `every_converted_mutator_runs_without_deadlock`, imports watchdog test. |
| 4 Weak v1 backups | I | README re-export guidance; v1 decrypt-only. |

### Tally

- IMPLEMENTED: 125
- PARTIAL: 4 (SC8, SC9, §5 smoke-in-PR, §6.1 CSP runtime check)
- MISSING: 0
- DIVERGES: 3 (tag regex — justified by ruling; pin-comment format — unjustified, Minor; `mutate_accounts` conditional save — unjustified, benign)

Scope additions beyond the spec, all backed by ledger Rulings: vendored tiny_http (F1), startup `harden_config_permissions` (L1), AUTH lock in `delete_account` (L2), KDF on `spawn_blocking` (M-7), `respond_text` security headers (F2), tray CSS extraction (D-F1), `persist-credentials: false` on all workflows (D3).

### End-to-end traces of in-scope audit findings

| Finding | Trace | Closed? |
|---|---|---|
| A1 | LAN `POST /api/invoke/export_accounts_slim_text`, no token → `handle_request` `web.rs:238` → `authorize` → `Err((401,…))` → `respond_error` → return. Nothing dispatched; body (if >1 KiB) never read. With token → `dispatch_command` `_` arm → 404. Rebinding page has no token (sessionStorage is per-origin). `text/plain` → 415 (after token). | Yes |
| A2 | Desktop: menu → modal (≥12, confirm) → `exportFullBackupFile(p)` → `save()` → `invoke export_accounts_full_encrypted_file{path,passphrase}` → `validate_new_passphrase` → `load_accounts` → `spawn_blocking(encode_full_v2, 600k)` → `write_private_file` (tmp `create_new` 0600 → write → fsync → rename → dir fsync). Web: same encode → base64 → browser download. | Yes |
| A3 | Covered by the A2 and A9 traces; `switch_to_account` → `write_private_file(~/.codex/auth.json)`; startup tightens existing 0755/0644. | Yes |
| A4 | `${{ inputs.version }}` only in `env:`; regex gate; `run:` blocks free of `${{ }}` (controller grep). | Yes |
| A5 | All actions SHA-pinned + Dependabot; `permissions: {}`. Protected `environment` for signing secrets is a documented follow-up (spec non-goal), not yet written down because the PR body doesn't exist. | Yes (code) |
| A6 | Strict CSP + freezePrototype; no inline styles/scripts. Runtime render check pending. | Yes, pending runtime check |
| A9 | Tauri `rename_account` → `update_account_metadata` → `mutate_accounts` (STORE_LOCK) → `load_accounts` → closure → `save_accounts` → `write_private_file`. Every listed mutator goes through it. | Yes (in-process) |
| A10 | `<img src=…/auth/callback?state=x&error=y>` → `classify_callback` → `Ignore("State mismatch")` → 400, `HandleResult::Continue`. | Yes |
| A11 | Body cap: yes. Client timeouts: yes. **Single-threaded server: still a one-request DoS** (I-1). | **Partial** |
| A15 | `packageManager: pnpm@10.34.7`, no `version: 9`, `--frozen-lockfile`, random delimiter. | Yes |
| A17 | `explorer.exe` absolute path, no `cmd.exe`, spawn-only success. | Yes |

## Part B — Whole-branch review

### Integration checks that passed

- **Tauri command signatures vs frontend args:** `export_accounts_full_encrypted_file(path, passphrase)` ← `{ path: selected, passphrase }`; `import_accounts_full_encrypted_file(path, passphrase: Option)` ← `{ path, passphrase: passphrase || null }`. Single-word arg names, so Tauri's camelCase conversion doesn't matter. All four backup commands plus every other command used by the UI are still registered in `lib.rs` `generate_handler!`; `add_account_from_file` and `export_accounts_slim_text` stay desktop-only, which is intentional.
- **web.rs arg structs vs platform.ts payloads:** `ExportEncryptedArgs{passphrase}` ← `{passphrase}`; `UploadEncryptedArgs{contentsBase64 (alias contents_base64), passphrase: Option}` ← `{contentsBase64, passphrase: null|string}`. Errors come back as JSON `{error}`, which the UI shows (`Full import failed: …`).
- **Desktop flow:** menu → `setBackupPassphraseMode` → modal → `onSubmit` clears the mode (the modal state resets via its effect) → handler → native dialog → invoke. Cancelling the dialog returns false and no toast is shown.
- **Lock ordering:** AUTH (tokio) → STORE (std) only; STORE is never held across `.await`; KDF runs on `spawn_blocking` outside STORE; no STORE → AUTH path.
- **CSP vs runtime styles:** React `style={{…}}` attributes need `'unsafe-inline'`, which works only because no page has inline `<style>` any more, so Tauri adds no style nonce. React's `createElement("style")` path only runs for `<style precedence>` hoisting, which the app doesn't use, and `'unsafe-inline'` would allow it anyway. No external fetch or images in `src/`.
- **README vs behavior:** the env var name, the ≥32/≥8 rule, the `Open:` line format, the slim-export message and the backup text all match the code.
- **Vendored crate:** the code change is limited to the drain + allow. Licenses kept. The `[patch.crates-io]` comment gives removal criteria.

### Findings

#### Critical
None.

#### Important

**I-1 — One unauthenticated request still freezes `codex-web` for every client indefinitely (SC8 / A11 not met).**
- Where: `src-tauri/vendor/tiny_http-0.12.0/src/util/equal_reader.rs:66-102` (drain on drop), together with `src-tauri/src/web.rs:215-219` (one handler thread) and tiny_http's accept loop `vendor/.../src/lib.rs:296-317` (no socket read timeout).
- What: tiny_http reads bodies of ≤1024 bytes eagerly on the connection thread. Larger bodies get an `EqualReader`, which is dropped when `Request::respond` consumes the request, **on the handler thread, after the response is written**. The patched `drop` still drains up to `min(Content-Length, 16 MiB)` with a blocking `read` and no timeout. A client that declares `Content-Length: 5000` (or anything from 1025 B to 16 MiB), sends no body and keeps the socket open gets its 401. After that the single handler thread blocks forever and no other request gets a response.
- Evidence: live probe in this review. The first request got `401 Unauthorized`; a concurrent `GET /api/health` timed out; health returned 200 only after the attacker closed the socket. The branch's `huge_content_length_does_not_crash_server` passes only because it uses lengths above the 16 MiB budget, which skip the drain.
- Why it blocks merge: the spec makes SC8 "every request gets a response" binding. The ledger's F1 ruling vendored tiny_http specifically to stop unauthenticated single-request DoS on this path. This is the same class from the same entry point, reachable by any LAN or tailnet peer without the token. It is pre-existing upstream behavior, but this branch touches both files and claims to fix it.
- Exact fix (minimal, in the already-vendored crate plus web.rs):
  1. In `vendor/tiny_http-0.12.0/src/lib.rs`, accept loop `Ok((sock, _)) => {`, add as the first statements:
     ```rust
     // codex-switcher patch: bound blocking reads/writes so an idle client cannot stall
     // the request thread (body drain on drop) or a pool thread. tiny_http already maps
     // TimedOut on header reads to 408.
     let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(10)));
     let _ = sock.set_write_timeout(Some(std::time::Duration::from_secs(10)));
     ```
     `EqualReader::drop` already `break`s on `Err`.
  2. In `web.rs` `run_lan_server`, stop serializing every client behind one slow socket. Wrap the server in `Arc<Server>` and run a small fixed pool (e.g. 4 threads), each looping `for request in server.incoming_requests() { handle_request(request, &runtime, &dist_dir, &token) }`, sharing `&Runtime` (a multi-thread `Runtime::block_on` may be called from several threads). Store and auth state are already protected by STORE_LOCK and AUTH_OPERATION_LOCK. Without step 2, step 1 alone still lets one script stall the server 10 s per connection, repeatedly.
  3. Regression test in `web.rs` tests, next to `huge_content_length_does_not_crash_server`: open a socket, send the unauthenticated `POST` with `Content-Length: 5000` and no body, **keep it open**, then assert `raw_status(addr, "GET /api/health …")` contains `200` within about 3 s. Also keep a variant with the socket held past the read timeout.
  - The same fix also protects the OAuth localhost server (`oauth_server.rs:147`, same vendored crate; local-only, lower impact).

#### Minor

- **m-1 — Custom tokens with URL- or header-hostile characters silently never authenticate.** `web.rs:99-107, 208`; `platform.ts:14-18`. The startup URL interpolates the raw token. `URLSearchParams` decodes `+` as a space, and `&`, `#` and `%` break parsing. Non-ASCII can't go in a `fetch` header or a tiny_http `AsciiString`. A trailing newline in the env value never matches, because `authorize` trims the provided token but `resolve_web_token` does not trim the stored one. Fix: in `resolve_web_token`, reject anything outside `[A-Za-z0-9._~-]` with a clear message, and add a test. Alternatively percent-encode the token in the printed URL and restrict it to visible ASCII. Fold in the deferred IPv6 `::` display bug: `display_host = if host == "0.0.0.0" || host == "::" { "localhost" } …`.
- **m-2 — Static error paths answer with tiny_http's bare 500.** `web.rs:387-392, 427-428`: `sanitize_path` failure (e.g. `GET /a/../b`) or an `fs::read` error returns `Err` before responding, so `Request::drop` sends an empty 500 with no CSP/nosniff and the error is logged. Harmless, but inconsistent with "every response carries headers". Fix: map `sanitize_path` errors to `respond_text(…, 400/404, …)`.
- **m-3 — Pin comments don't follow spec `# vX.Y.Z`.** Use `# v4.4.0` / `# v5.1.0` (checkout), `# v4.4.0` / `# v7.1.0` (setup-node), `# v4.3.0` (pnpm/action-setup) and `# v0.6.2` (tauri-action), all verified above. Dependabot keeps them current either way.
- **m-4 — Drain budget skip desyncs the connection.** `equal_reader.rs:77-81`: a declared body over 16 MiB is not drained, so the bytes that follow are parsed as the next request on the same connection. With one direct client that's harmless. Behind a connection-reusing proxy (the README recommends `tailscale serve`), it's a request-smuggling and response-desync primitive (smuggled requests still need the token). Fix with I-1: after skipping the drain, have tiny_http close the connection. Simplest is to set the `FusedReader`/connection to `no_more_requests`, or to answer oversize `Content-Length` in `web.rs` with a `Connection: close` request flag. Otherwise document it.
- **m-5 — Unverified: Origin check behind `tailscale serve`.** If the proxy rewrites `Host` to `127.0.0.1:3210` while the browser sends `Origin: https://<node>.ts.net`, every UI call returns 403. Add one tailscale-serve smoke line to the PR. If it fails, compare against `X-Forwarded-Host` only when the peer is loopback.
- **m-6 — `mutate_accounts` skips unchanged saves.** A spec divergence with no ruling (see §3.4). Note it in the PR or spec changelog; no code change.
- **m-7 — Process/ledger hygiene before PR.** The ledger has no "Task 5: complete" / "Task 6: complete" lines, and "Batch B re-review: pending (dispatched on d488f54)" is unresolved. The deferred entry "Task 9: 3 non-release workflows lack persist-credentials: false" is stale (fixed in 2fe876e). The PR body `docs/superpowers/plans/2026-10-17-security-hardening-pr.md` (plan T11 step 4) is not drafted, which leaves SC verification lines, smoke results, the CSP runtime result, the A16/protected-environment follow-ups, pnpm branch and "Windows not compiled locally" unrecorded.

### Deferred-minor triage

| Deferred minor | Pre-merge? | Reason |
|---|---|---|
| A: oauth_server.rs:329 prefix strip | No | Cosmetic. |
| A: storage.rs:459 mtime-based test weak | No | The test still passes the meaningful check on APFS/ext4. |
| A: storage.rs:538 deadlock test mislabels panics | No | The account.rs watchdog already distinguishes them; cosmetic. |
| A: secure_fs.rs:74 dangling symlink fails closed, undocumented | No | Fail-closed is right; one doc-comment line optional. |
| A: export creates missing parents 0700, undocumented | No | Safe default. |
| A: http.rs singleton test doesn't assert timeouts | No | reqwest doesn't expose them. |
| A: storage.rs:414 `seeded()` return unused | No | Test hygiene. |
| T7: import-time capture untested | No | Logic is tested via `captureWebTokenFromLocation`. |
| T7: tests miss no-token / passthrough / arg shapes | No | Arg shapes cross-checked manually in this review. |
| T7: no aria-describedby | No | a11y polish. |
| T7: no Escape/backdrop/focus restore | No | Matches existing modals. |
| T7: wrong import passphrase needs menu reopen | No | UX only. |
| T7: slim import has no web guard | No | Backend command is authenticated; intended. |
| T6: CommandFailure 400 readability | No | — |
| T6: `application/jsonp` accepted | No | Token gates first; not a CORS-safelisted type, so preflight is still forced. |
| T6: 401 lacks `WWW-Authenticate` | No | Optional. |
| T6: IPv6 `::` broken URL | No (bundle with m-1) | Cheap; same lines. |
| T5: header-tamper test also changes key | No | AAD test covers the binding. |
| T6: no socket-level gate test | **Yes, partially** | The I-1 regression test is socket-level. Add 401/415 assertions through the same harness while you're there. |
| T8: CSP only build-verified | **Yes** | Spec §6.1 and plan T11.4.5 require the runtime result (or an explicit "not run") in the PR before merge. |
| T9: 3 workflows lack persist-credentials | Already fixed | Stale ledger entry; remove. |
| T9: updater-tests.yml uses npm | No | No install step; `npm run` of a node script only. |
| T8: explorer spawn ≠ valid .lnk | No | Documented trade-off required by spec §3.9. |
| Batch B concern: bodies >16 MiB not drained | **Yes, via I-1 / m-4** | Same code. |
| Batch B concern: crate-level `allow(warnings)` in vendored lib.rs | No | Acceptable for third-party code; mirrors the intent of keeping the clippy baseline. |

## Verdict

**Fix then merge.**

Must fix before merge:
1. I-1: socket read/write timeouts in vendored tiny_http, a small handler pool in `run_lan_server`, and a socket regression test for the idle-body stall.
2. Record the CSP runtime check (or an explicit "not run") and the smoke results in the PR body; complete the Batch B re-review and mark Tasks 5/6 complete in the ledger (m-7).

Recommended in the same pass (cheap, same files): m-1 (token charset + `::` display), m-2, m-3, m-4.

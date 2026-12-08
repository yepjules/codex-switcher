# Batch B report (Tasks 5-6)

Status: DONE_WITH_CONCERNS (minor, see below)

## Commits
- 97fc458 feat: passphrase-protected v2 full backups with legacy v1 import
- 0a1ece9 fix: require bearer token for LAN web API and harden responses

## Task 5 - v2 backups (src-tauri/src/commands/account.rs, minimal call-site fix in web.rs)
- Constants renamed/added per brief; `FULL_PRESET_PASSPHRASE` -> `LEGACY_V1_PASSPHRASE` (doc: read-only compat, never for new exports).
- `validate_new_passphrase`, `encode_full_v2` (49-byte header as AAD), `decode_full` (size cap, len>=5, magic, dispatch v1/v2/other), `derive_encryption_key(.., iterations)`, shared `decrypt_payload`.
- Export commands validate first; import commands take `Option<String>`; `mutate_accounts(|current| merge...)` pattern kept as-is.
- Tests (`backup_tests` module, 10 tests): all brief cases incl. AAD binding, header tamper, truncation sweep, and the no-deadlock real-import-path test (bytes, file, slim; 4 accounts final, re-import 0/1).
- RED: `cargo test --lib backup_tests` -> compile errors (decode_full / encode_full_v2 / validate_new_passphrase / LEGACY_V1_PASSPHRASE etc. not found; signature mismatches).
- GREEN: `cargo test` -> 94 passed, 0 failed, 1 ignored. clippy warnings 34.

## Task 6 - web hardening (web.rs, bin/codex-web.rs, Cargo.toml/lock)
- Added `MAX_BODY_BYTES`, `resolve_web_token`, `authorize` (token via `subtle` ct_eq -> Origin -> Content-Type), `read_body_limited`, `parse_json_body`, `static_security_headers`, `respond_error`.
- `invoke_web_command` now returns `(u16, String)`: unknown/removed -> 404, command errors -> 400 (internal `CommandFailure` enum so `?` on String errors still works).
- Removed `export_accounts_slim_text` and `add_account_from_file` arms, imports, `FileImportArgs`.
- `respond_json` adds nosniff + no-store; `serve_file` adds the static security headers.
- `run_lan_server(host, port, token)` keeps `harden_config_permissions()`; prints `Open: http://<display_host>:<port>/#token=...` and the all-interfaces reminder (only when host is 0.0.0.0).
- Tests (`web::tests`, 10 tests) cover the full table in the brief.
- RED: `cargo test --lib web::` -> compile errors (authorize, read_body_limited, parse_json_body, resolve_web_token, static_security_headers, MAX_BODY_BYTES not found).
- GREEN: `cargo test` -> 104 passed, 0 failed, 1 ignored. clippy warnings 34 (= baseline).
- Cargo.lock diff: exactly one added line, `+ "subtle",` in the root package's dependency list.

## Smoke (host forced to 127.0.0.1, port 3299, fresh temp HOME, token generated and never echoed)
- POST list_accounts, no token: 401
- with token + application/json: 200
- with token + text/plain: 415
- export_accounts_slim_text with token: 404
- invalid JSON body with token: 400
- GET /: content-security-policy, x-content-type-options, referrer-policy, x-frame-options all present
- Server killed afterwards (pgrep confirms no process).

## Files changed
src-tauri/src/commands/account.rs, src-tauri/src/web.rs, src-tauri/src/bin/codex-web.rs, src-tauri/Cargo.toml, src-tauri/Cargo.lock.
(`pnpm build` produced untracked-ignored `dist/` for the smoke test; not committed.)

## Self-review / concerns
- `cargo fmt` (whole crate) reformatted unrelated files; I reverted them and used `rustfmt` on touched files only.
- `tiny_http::HeaderField::equiv` requires `&'static str`, so `find_header` takes a static name.
- Origin check strips the scheme and compares authority to Host case-insensitively; an Origin without `://` is rejected 403.
- Bearer scheme match is case-insensitive; token itself compared in constant time.
- Frontend (platform.ts, App.tsx, modal) still calls the old backend signatures; it is a later task, so web UI and Tauri export/import will not work until then.
- Task 5 tests run ~16 s total (PBKDF2 in debug builds); acceptable.
- Smoke used 127.0.0.1 rather than the default 0.0.0.0 bind to avoid exposing the temp server on the LAN.

---

# Fix round 1 (batch B)

## Changes
- F1: vendored tiny_http 0.12.0 at src-tauri/vendor/tiny_http-0.12.0 (LICENSE files kept; tests/benches/examples dropped) and added it under `[patch.crates-io]` with removal comment. Only `EqualReader::drop` changed: drains through a fixed 8 KiB buffer, stops after a 16 MiB budget, and skips draining entirely when the declared size exceeds the budget (otherwise the single handler thread would block on a client that never sends the body). Also added `#![allow(warnings, clippy::all)]` in the vendored lib.rs so our clippy count is unchanged (it was 37 without it). Cargo.lock: tiny_http loses its `source`/`checksum` lines (now a path source).
- F2: `respond_text` (405 / static 404) now adds `static_security_headers()`.
- M-1: `imports_run_under_store_lock_without_deadlock` now runs its body (own TestHome and current-thread runtime) on a std::thread; the test thread uses `recv_timeout(60s)` and panics "deadlock" on timeout. No other test used `tokio::time::timeout`.
- M-2: `static_security_headers` uses `.expect("static header is valid")`; existing `static_headers_present` asserts all four headers.
- M-7: `encode_full_v2_blocking` / `decode_full_blocking` wrap the sync helpers in `tokio::task::spawn_blocking`; used by the 2 export and 2 import commands. Sync helpers unchanged.
- M-8: `token_length_and_diversity_boundaries` (31 chars -> Err, 32 chars/8 distinct -> Ok, 32 chars/7 distinct -> Err).

## Tests / evidence
- New tests: `huge_content_length_does_not_crash_server` (real tiny_http server on 127.0.0.1:0 with `handle_request`; Content-Length 18446744073709551615 and 9223372036854775807, no token -> 401, then GET /api/health -> 200), `error_responses_carry_security_headers` (405 has CSP and X-Frame-Options), `token_length_and_diversity_boundaries`.
- RED (patch line commented out in Cargo.toml): `cargo test --lib huge_content` -> `thread panicked ... raw_vec ... capacity overflow`, then the test failed with a WouldBlock read error (server thread dead).
- GREEN: `cargo test` -> 107 passed, 0 failed, 1 ignored; `cargo test --locked` -> 107 passed, 0 failed, 1 ignored.
- `cargo clippy --all-targets 2>&1 | grep -c '^warning'` -> 34.
- Smoke (codex-web, temp HOME, generated token not echoed, 127.0.0.1:3298, raw requests via nc): for Content-Length 18446744073709551615 and 9223372036854775807: unauthenticated POST -> 401; GET /api/health with the huge Content-Length -> 200; process alive: yes; /api/health afterwards -> 200. Server killed (pgrep: none).

## Files
src-tauri/Cargo.toml, src-tauri/Cargo.lock, src-tauri/src/web.rs, src-tauri/src/commands/account.rs, src-tauri/vendor/tiny_http-0.12.0/** (new; the vendored dir still contains upstream .github, .gitignore, .gitattributes since recursive delete was blocked in this environment; harmless).

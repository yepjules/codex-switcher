# Batch A report (Tasks 1-4)

Commits:
- df60a01 feat: add atomic private file writer
- d1f8822 fix: serialize account store mutations and write secrets atomically
- 31a6597 fix: add connect and request timeouts to all HTTP calls
- (HEAD) fix: ignore stray OAuth callbacks instead of aborting login

## Implemented
- T1: `src-tauri/src/auth/secure_fs.rs` (`write_private_file`, `ensure_private_dir`, private `rename_with_retry`); 8 tests. Symlinks resolved via canonicalize; temp `.{name}.tmp-{pid}-{16hex}` with create_new + 0600; fsync file, rename (5x50ms retry on Windows only), best-effort parent fsync; temp removed on error.
- T2: `mutate_accounts` + `STORE_LOCK` (poison recovered), snapshot-compare save; `save_accounts` private; `seed_accounts_for_test` (cfg(test)); all 7 storage mutators, `load_account_reconciling_live_auth` (now pub(crate)), switch path and 3 import merges converted; `switcher.rs` and `write_encrypted_file` use `write_private_file` (the `create_dir_all(~/.codex)` in switch was dropped; `write_private_file` creates a missing parent as 0700, never chmods an existing one); `TestHome::share()` / `SharedTestHome::install()` / `SharedGuard`; `merge_accounts_store` made pub(crate); oauth_tests seeds via helper. 5 new tests in `storage::mutation_tests`.
- T3: `api/http.rs` `http_client()` OnceLock (10s connect, 30s total); 6 call sites replaced (token refresh keeps its per-request timeout).
- T4: `classify_callback` / `CallbackAction` in oauth_server.rs; handler uses match; 7 tests.

## TDD evidence
- T1 RED: `cargo test secure_fs` before registering `pub mod secure_fs;` ran 0 tests (module not compiled); after registering, GREEN: `8 passed`.
- T2 RED (mutation check): with the lock line replaced by `let _guard = ();`, `cargo test concurrent_mutations` FAILED 3/3 runs (`assertion left == right failed, left: 1` vs 16 expected). Lock restored, GREEN. Caveat: implementation was written before the tests, so no earlier compile-red run was captured; the mutation check substitutes.
- T3 RED: `cargo test http_client` before registering the module: `running 0 tests`. GREEN afterwards: 75 passed.
- T4: implementation written before tests; no red run captured (caveat). GREEN: 82 passed, 1 ignored.

## Acceptance
- `grep -rn 'save_accounts(' src`: only `storage.rs` definition, the call inside `mutate_accounts`, and `seed_accounts_for_test`.
- `grep -rn 'fs::write' src`: only test code (secure_fs.rs test, storage.rs test).
- `grep -rn 'Client::new()' src`: empty.
- `cargo test`: 82 passed, 0 failed, 1 ignored (baseline 61 + 8 + 5 + 1 + 7).
- clippy warnings: 34 (baseline 34).

## Files changed
src-tauri/src/auth/{secure_fs.rs (new), mod.rs, storage.rs, switcher.rs, token_refresh.rs, test_support.rs, oauth_server.rs}, src-tauri/src/api/{http.rs (new), mod.rs, usage.rs}, src-tauri/src/commands/{account.rs, account_stats.rs, oauth_tests.rs}.

## Self-review / concerns
- rustfmt was run only on files I touched; it also reformatted a few pre-existing lines inside them (small diff noise). `auth/mod.rs` has a pre-existing fmt diff, left untouched.
- Switch path: `switch_account_by_id` still does an initial `load_accounts()` read outside the lock to find the target and to short-circuit when already active; the sync is under `mutate_accounts`, which returns the refreshed target. The later `set_active_account` / `touch_account` are separate lock acquisitions (guarded by `AUTH_OPERATION_LOCK`), as before.
- The 30 s total client timeout also applies to warmup/streaming requests in `api/usage.rs` (per spec); flag if streaming warmups need a longer per-request timeout.
- `CallbackAction::Fail` for provider errors still echoes `error`/`error_description` in the 400 body, as before (spec only requires constant body for the Ignore case).
- Windows rename retry path is only unit-tested via the injected closure.

## Fix round 1
- F1: added `harden_config_permissions()` in `auth/storage.rs` (unix: only if config dir exists, `ensure_private_dir`, then 0600 on accounts.json/settings.json if present; never touches ~/.codex; no-op on non-unix). Called best-effort (eprintln on error) from the Tauri `.setup` in `lib.rs` and the start of `web::run_lan_server` (used by codex-web). Tests: `harden_config_permissions_tightens_existing_install`, `harden_config_permissions_missing_dir_is_ok_and_not_created`. RED: `cargo test harden_config` -> `error[E0425]: cannot find function harden_config_permissions`. GREEN below.
- F2: `delete_account` now takes `AUTH_OPERATION_LOCK` first. Deadlock check: it only calls `remove_account` -> `mutate_accounts` (STORE_LOCK, std mutex), which never takes AUTH_OPERATION_LOCK; lock order AUTH -> STORE preserved. Other callers (web.rs dispatch, tauri handler) hold no AUTH lock.
- Gates: `cargo test` -> 84 passed, 0 failed, 1 ignored; `cargo clippy --all-targets 2>&1 | grep -c '^warning'` -> 34.

# Batch A (Tasks 1–4) code-quality review — b31fe47..2c0fedc

### Spec Compliance: ✅ (with ⚠️ for items the diff can't show)

**Task 1, `secure_fs.rs`: ✅**
- Missing: nothing.
  - All three functions exist with the signatures in the brief.
  - The temp name is `.{name}.tmp-{pid}-{16hex}`, using `rand::rng().fill_bytes`.
  - The temp file is opened with `create_new` and mode 0600. It is fsynced and dropped before the rename.
  - Retries are 5×50 ms on Windows and 0 on Unix, and only on `PermissionDenied` or OS error 32.
  - The parent-directory fsync is best effort, and the temp file is removed on any failure.
  - All 8 tests in the brief are present.
- Extra: symlinks are resolved with `canonicalize`. The brief asks for this through its link-preservation test, so it isn't scope creep.
- Misunderstood: nothing.

**Task 2, store mutations and atomic secret writes: ✅**
- `STORE_LOCK` is a `std::sync::Mutex`, and a poisoned lock is recovered.
- `mutate_accounts` compares serialized snapshots and only saves when something changed. `save_accounts` is now private, and `seed_accounts_for_test` is `#[cfg(test)]`.
- All 7 storage mutators were converted, plus `load_account_reconciling_live_auth`, the switch path and the 3 import merges.
  - In `load_account_reconciling_live_auth`, `read_current_auth()` is still only called for the active account (`token_refresh.rs:162-175`).
  - The slim import has the comment the brief asks for (`account.rs:248-249`).
- `switcher.rs` and `write_encrypted_file` now use `write_private_file`, and nothing chmods `~/.codex`.
- `share`/`install`/`SharedGuard` are in place, and `install` asserts the thread has no home yet.
- `oauth_tests.rs` now seeds through the test helper.
- Acceptance greps, re-run by the reviewer:
  - `save_accounts(` appears only in its definition (`storage.rs:146`), inside `mutate_accounts` (`storage.rs:174`) and inside `seed_accounts_for_test` (`storage.rs:182`).
  - `fs::write` appears only in test code (`secure_fs.rs:208`, `storage.rs:478`).
- All 5 required tests are present.
- Extra: the `create_dir_all(~/.codex)` call in `switch_to_account` was dropped. `write_private_file` still creates a missing parent as 0700, so this is equivalent and allowed by the spec.

**Task 3, shared HTTP client: ✅**
- `http_client()` is a `OnceLock` with a 10 s connect timeout and a 30 s total timeout, and the builder uses `.expect("static reqwest config")`.
- All 7 call sites are replaced. The report says 6; that's a miscount, not a gap.
- The per-request `.timeout(10s)` in token refresh is kept (`token_refresh.rs:306`).
- `grep 'Client::new()'` returns nothing.

**Task 4, OAuth callback classification: ✅**
- `CallbackAction` and `classify_callback` are module-private, and the state check now runs before the error and code branches.
- `Ignore` returns 400 with a constant body and the server keeps waiting.
- All 7 cases from the brief's table have a test.

**⚠️ Not verifiable from the diff:**
- The claims that `cargo test` passes (82) and clippy stays at 34 warnings. Not re-run.
- Windows behaviour of the rename retry. It's only tested through the injected closure.
- Whether streaming warmups in `api/usage.rs` can take more than 30 s. The implementer flagged this too.

### Strengths
- **Lock ordering is correct.**
  - Every `mutate_accounts` call site was checked: all closures are synchronous, none `.await`, and none take `AUTH_OPERATION_LOCK` or nest another `mutate_accounts` call.
  - `read_current_auth` (`switcher.rs:121`) is plain file I/O with no store access, so calling it inside the lock can't deadlock.
- **Making `save_accounts` private turns the "always go through `mutate_accounts`" rule into a compile-time guarantee.** That's better than relying on the grep.
- **The switch path takes the target account from the freshly locked store** (`account.rs:161-168`), not from the stale index captured before the lock.
- **The tests check real behaviour.**
  - The concurrency test was checked by removing the lock; it then failed 3 out of 3 times.
  - The classifier tests would catch the old ordering bug: the "wrong state plus error" case fails against the base code.
  - `save_tightens_existing_dir_and_file` covers migrating an existing 0755 directory and 0644 file.
- **Error context is consistent and no errors are swallowed.** The only ignored results are the best-effort parent fsync and the temp-file cleanup, both of which the brief requires.

### Issues

**Critical:** none.

**Important:** none.

**Minor**
1. **`src-tauri/src/auth/oauth_server.rs:329`: the response body for `Fail` is rebuilt by matching on message text.** It uses `msg.strip_prefix("OAuth error: ")` to turn the message back into the `"OAuth Error: …"` body. If someone rewords the message, the body changes silently.
   - Fix: either give `Fail` separate fields (`Fail { body, err }`), or split it into two variants (`ProviderError`, `MissingCode`) and build both strings in `classify_callback`.
2. **`src-tauri/src/auth/storage.rs:459-467`: `mutate_without_change_skips_write` compares modification times after a 10 ms sleep.** On a filesystem with coarse timestamps (HFS+ is 1 s, some network or FAT mounts are 2 s), the test would pass even if a write happened.
   - Fix: compare the inode (`MetadataExt::ino`) instead. The atomic rename always creates a new inode, so a skipped write keeps the same one.
3. **`src-tauri/src/auth/storage.rs:538-541`: the deadlock test reports any failure as a deadlock.**
   - If any `.unwrap()` on the worker thread panics, `tx` is dropped and `recv_timeout` returns `Disconnected` straight away.
   - The test still fails, which is correct, but with the message "deadlock: a converted mutator did not return", which is misleading.
   - Fix: match on `RecvTimeoutError::Timeout` versus `Disconnected`, or keep the `JoinHandle` and join it when the channel disconnects so the real panic is shown.
4. **`src-tauri/src/auth/secure_fs.rs:74`: a dangling symlink now returns an error instead of creating its target.** `canonicalize` fails if the link's target doesn't exist ("Failed to resolve symlink"); the old `fs::write` would have created the target file. Failing loudly is defensible, but it is an undocumented behaviour change.
   - Fix: either note it in the doc comment, or fall back to `read_link` resolved against the link's parent directory.
5. **`src-tauri/src/auth/secure_fs.rs:83` with `src-tauri/src/commands/account.rs:674`: a user-chosen export path now gets missing parent directories created as 0700.** Before, `fs::write` simply failed. The Tauri save dialog makes this mostly harmless, but it's a quiet change to the export behaviour. A one-line comment would be enough.
6. **`src-tauri/src/api/http.rs:24`: `http_client_is_singleton` doesn't check the timeouts.** reqwest has no API to read back the configured timeouts, so this is the test the plan asked for. Labelled plan-mandated, and acceptable.
7. **`src-tauri/src/auth/storage.rs:414`: `seeded()` returns IDs that every caller ignores (`_`).** Small cleanup.

### Assessment
**Task quality: Approved.** All four tasks match their briefs, the lock-ordering and re-entry rules hold at every call site, and the tests would fail against a wrong implementation, which makes up for TDD being only partly followed on Tasks 2 and 4. The remaining issues are robustness and readability fixes that can be done in the whole-branch pass.

### Verification
- Read-only review, apart from this file. The diff file was read in full.
- Acceptance greps and lock-ordering checks were re-run in `src-tauri/src`.
- `cargo test` and clippy were not re-run.

### Task 2: Route all secret writes and store mutations through safe paths (§3.3 call sites, §3.4)

**Files:**
- Modify: `src-tauri/src/auth/storage.rs`
- Modify: `src-tauri/src/auth/switcher.rs:38-60`
- Modify: `src-tauri/src/auth/token_refresh.rs:158-170`
- Modify: `src-tauri/src/commands/account.rs:150-165, 225-295, ~657` (`write_encrypted_file`)
- Modify: `src-tauri/src/auth/test_support.rs`
- Modify: `src-tauri/src/commands/oauth_tests.rs` (`save_accounts` → test seed helper)

**Interfaces:**
- Consumes: Task 1 `write_private_file`, `ensure_private_dir`.
- Produces:
  - `pub fn mutate_accounts<R>(f: impl FnOnce(&mut AccountsStore) -> anyhow::Result<R>) -> anyhow::Result<R>`
  - `#[cfg(test)] pub(crate) fn seed_accounts_for_test(store: &AccountsStore) -> anyhow::Result<()>`
  - `save_accounts` becomes private (`fn`).
  - `test_support::TestHome::share(&self) -> SharedTestHome` plus `SharedTestHome::install(&self) -> SharedGuard`. These install the same root in another thread; the guard clears the thread-local on drop without deleting anything.

- [ ] **Step 1: Write failing tests** in `storage.rs` `#[cfg(test)] mod tests`:
  - `concurrent_mutations_do_not_lose_writes`: create a `TestHome` and seed an empty store. Spawn 16 `std::thread`s; each does `home.share().install()`, then `add_account(<unique StoredAccount>)`. Join all and assert `load_accounts()?.accounts.len() == 16`.
  - `mutate_error_leaves_store_unchanged`: seed 1 account; `mutate_accounts(|s| { s.accounts.clear(); anyhow::bail!("x") })` is Err, and there is still 1 account on disk.
  - `mutate_without_change_skips_write` (unix): seed, record the mtime, sleep 10 ms, `mutate_accounts(|_| Ok(()))`, and assert the mtime is unchanged.
  - `save_tightens_existing_dir_and_file` (unix): pre-create `.codex-switcher` 0755 and `accounts.json` 0644, call `add_account`, then assert 0700 / 0600.
  - `every_converted_mutator_runs_without_deadlock` (spec §6 risk 3). Run the body on a spawned thread that installs `home.share()` and signals over an `mpsc` channel; the main thread does `recv_timeout(Duration::from_secs(10))` and panics with "deadlock" on timeout. Inside a seeded store (2 ChatGPT accounts, one active), call each once and assert it returns:
    - `add_account`, `set_active_account`, `touch_account`, `update_account_metadata`, `update_account_chatgpt_tokens`, `set_masked_account_ids`, `remove_account`;
    - `token_refresh::load_account_reconciling_live_auth`, with a seeded `~/.codex/auth.json`, made `pub(crate)` for the test if needed;
    - `mutate_accounts(|s| { let (m, _) = merge_accounts_store(std::mem::take(s), AccountsStore::default()); *s = m; Ok(()) })`, standing in for the switch-path and import merges (make `merge_accounts_store` `pub(crate)` if needed).
- [ ] **Step 2: Run them and confirm they fail.** `cargo test storage::tests` → FAIL (`mutate_accounts`/`share` undefined).
- [ ] **Step 3: Implement.**
  - `static STORE_LOCK: std::sync::Mutex<()> = Mutex::new(())`. Recover poison with `unwrap_or_else(|e| e.into_inner())`.
  - `mutate_accounts`: lock → `load_accounts` → `serde_json::to_vec(&store)` snapshot → `f(&mut store)` → if Err return Err → if `to_vec(&store) != snapshot` call `save_accounts` → return R.
  - `save_accounts` / `save_app_settings`: `ensure_private_dir(config_dir)` then `write_private_file(path, json)`. Delete the `set_permissions` blocks.
  - Rewrite `add_account`, `remove_account`, `set_active_account`, `touch_account`, `update_account_metadata`, `update_account_chatgpt_tokens` and `set_masked_account_ids` as `mutate_accounts(|store| { …existing body minus load/save… })`.
  - `token_refresh.rs::load_account_reconciling_live_auth`: `mutate_accounts(|store| { let is_active = …; if is_active { if let Some(auth) = read_current_auth()? { reconcile_active_account_from_auth(store, account_id, &auth); } } find account; Ok((account.clone(), is_active)) })`. `read_current_auth()` must stay inside the active branch, as today, so a malformed `auth.json` can't break refreshes for non-active accounts. It's sync file I/O with no `.await`, so it's allowed inside the closure.
  - `account.rs` switch path (:161): `mutate_accounts(|store| { sync_active_account_tokens(store, &auth); Ok(()) })`, then re-read the target account from the returned or reloaded store for the rest of the function.
  - `account.rs` imports (:243, :279, :293): after decode/validate (and the `await` for slim), do `let summary = mutate_accounts(|current| { let (merged, summary) = merge_accounts_store(std::mem::take(current), imported); *current = merged; Ok(summary) })`. The slim path builds `existing_names` from a `load_accounts()` snapshot before the network call; that's acceptable because merge re-checks duplicates. Leave a comment saying so.
  - `switcher.rs::switch_to_account`: `write_private_file(&auth_path, content.as_bytes())`, with no chmod block and no `ensure_private_dir` for `~/.codex`.
  - `account.rs::write_encrypted_file`: `write_private_file(Path::new(path), bytes)`.
  - `test_support`: add `share`/`install` as described above. Assert in `install` that the thread has no home yet.
  - `oauth_tests.rs`: replace `save_accounts(` with `seed_accounts_for_test(`.
- [ ] **Step 4: Run all tests and check acceptance.**
  - `cargo test` → all PASS (61 previously plus the new tests).
  - `grep -rn 'save_accounts(' src-tauri/src | grep -v 'fn save_accounts\|mutate_accounts\|seed_accounts_for_test'` → only the single call inside `mutate_accounts`/`seed_accounts_for_test`.
  - `grep -rn 'fs::write' src-tauri/src` → none outside tests.
- [ ] **Step 5: Commit.** `git commit -m "fix: serialize account store mutations and write secrets atomically"`


### Task 5: Backup format v2 with user passphrase — backend (§3.2)

**Files:**
- Modify: `src-tauri/src/commands/account.rs` (constants ~:39-44, export/import commands :251-295, `encode_full_encrypted_store`/`decode_full_encrypted_store`/`derive_encryption_key` ~:555-636)
- Test: same file, `#[cfg(test)] mod tests` (create one if absent)

**Interfaces:**
- Produces (Tauri commands; argument names are camelCased by Tauri to `passphrase`):
  - `export_accounts_full_encrypted_file(path: String, passphrase: String) -> Result<(), String>`
  - `export_accounts_full_encrypted_bytes(passphrase: String) -> Result<Vec<u8>, String>`
  - `import_accounts_full_encrypted_file(path: String, passphrase: Option<String>) -> Result<ImportAccountsSummary, String>`
  - `import_accounts_full_encrypted_bytes(bytes: Vec<u8>, passphrase: Option<String>) -> Result<ImportAccountsSummary, String>`
  - Internals: `fn encode_full_v2(store: &AccountsStore, passphrase: &str, iterations: u32) -> anyhow::Result<Vec<u8>>`, `fn decode_full(file_bytes: &[u8], passphrase: Option<&str>) -> anyhow::Result<AccountsStore>`, `fn validate_new_passphrase(p: &str) -> anyhow::Result<()>`.
- Constants:
  - `FULL_FILE_VERSION_V1: u8 = 1`, `FULL_FILE_VERSION_V2: u8 = 2`
  - `FULL_KDF_ITERATIONS_V1 = 210_000`, `FULL_KDF_ITERATIONS_V2 = 600_000`
  - `MIN_KDF_ITERATIONS = 100_000`, `MAX_KDF_ITERATIONS = 2_000_000`
  - `MIN_PASSPHRASE_CHARS = 12`
  - Rename `FULL_PRESET_PASSPHRASE` → `LEGACY_V1_PASSPHRASE` with the doc comment from §3.2.

- [ ] **Step 1: Write failing tests:**
  - `v2_round_trip`: encode a store with 1 account using `"correct horse battery"` (iterations 100_000 for test speed, via `encode_full_v2`), decode it with `Some` of the same passphrase, and assert the account names are equal.
  - `v2_wrong_passphrase_fails`: the error contains "wrong passphrase".
  - `v2_missing_passphrase_fails`: both `None` and `Some("")` give errors containing "passphrase-protected".
  - `short_passphrase_rejected`: `validate_new_passphrase("short")` errors with exactly "Passphrase must be at least 12 characters"; the 12-char `"abcdefghijkl"` is Ok; the 12-scalar string `"ééééééééééé1"` is Ok.
  - `v1_legacy_still_imports`: build a v1 blob with the old layout (magic | 1 | salt | nonce | ct, key = PBKDF2(LEGACY_V1_PASSPHRASE, 210_000), no AAD) using a test helper, then `decode_full(&blob, None)` and `decode_full(&blob, Some(""))` both Ok.
  - `v2_iterations_out_of_range_rejected`: hand-edit the header iterations to 50_000 and then to 5_000_000 → "header is invalid".
  - `v2_header_tamper_fails` (spec §5 "iteration byte flipped"): change the low byte of the iteration field so the value stays in range (e.g. 100_000 → 100_001) → decrypt error.
  - `v2_header_is_bound_as_aad`. Proves AAD binding independently of key derivation: encode a blob, derive the key from its salt and iterations with `derive_encryption_key`, then decrypt the ciphertext directly with `Payload { msg, aad: &[] }` → Err, and with `aad: &blob[..49]` → Ok.
  - `imports_run_under_store_lock_without_deadlock` (spec §6 risk 3, real import paths). Inside a `TestHome` seeded with 1 account, using a `#[tokio::test(flavor = "current_thread")]` wrapped in `tokio::time::timeout(Duration::from_secs(20), …)`, run each and assert it returns Ok:
    - `import_accounts_full_encrypted_bytes(v2 blob of a store with one account named "imported-bytes", Some(pass))`;
    - `import_accounts_full_encrypted_file(path to a v2 blob of a store with one account named "imported-file", written into the TestHome, Some(pass))`;
    - `import_accounts_slim_text(<slim payload with one API-key account named "imported-slim">)`. API-key accounts need no network refresh; build it with the existing slim encoder from a store with one `AuthData::ApiKey` account.

    Then assert the final store has exactly 4 accounts (1 seeded + 3 imported), each summary has `imported_count == 1`, and running the bytes import a second time returns `imported_count == 0`, `skipped_count == 1`.
  - `truncated_inputs_error_without_panic`: for every length 0..=60 of a valid v2 blob's prefix, and every length 0..=50 of a valid v1 blob's prefix, `decode_full(prefix, Some("correct horse battery"))` returns Err without panicking. Prefixes of 45–49 bytes for v2 must give "invalid or truncated".
- [ ] **Step 2: Run them and confirm they fail.** `cargo test full_` (or the test module name) → FAIL.
- [ ] **Step 3: Implement.**
  - v2 layout and AAD per §3.2: the AAD is `&out[..4+1+4+16+24]`; use `cipher.encrypt(nonce, Payload { msg, aad })`.
  - `decode_full` checks the size cap, then `len >= 5` and the magic, then dispatches on byte 4:
    - v1 → require `len > 45`, then the legacy path (ignores the passphrase);
    - v2 → require `len > 49` ("Encrypted file is invalid or truncated"), check the passphrase is non-empty, check the iterations range, then derive and decrypt with AAD;
    - other → the existing "Unsupported" error.
  - `derive_encryption_key(passphrase, salt, iterations)` gains an iterations parameter.
  - Export commands call `validate_new_passphrase` first.
- [ ] **Step 4: Run the tests and confirm they pass.** `cargo test` PASS. Note that `web.rs` won't compile until Task 6 updates its call sites; do the minimal compile fix there in this task by passing `args.passphrase` through, and leave the rest of Task 6 for Task 6.
- [ ] **Step 5: Commit.** `git commit -m "feat: passphrase-protected v2 full backups with legacy v1 import"`


### Task 1: `secure_fs` — atomic private file writes (§3.3)

**Files:**
- Create: `src-tauri/src/auth/secure_fs.rs`
- Modify: `src-tauri/src/auth/mod.rs` (add `pub mod secure_fs;`)

**Interfaces:**
- Produces:
  - `pub fn write_private_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()>`
  - `pub fn ensure_private_dir(path: &Path) -> anyhow::Result<()>`
  - `fn rename_with_retry(from: &Path, to: &Path, rename: impl FnMut(&Path, &Path) -> std::io::Result<()>, retries: u32, delay: Duration) -> std::io::Result<()>`. This is private.
    - Behavior: 1 initial attempt plus up to `retries` additional attempts, retrying only on `PermissionDenied` or raw OS error 32.
    - Callable on all platforms for testability. Windows passes `retries = 5` (§3.3: 5 retries × 50 ms); Unix passes 0.

- [ ] **Step 1: Write failing tests** in `secure_fs.rs` `#[cfg(test)] mod tests`, using `std::env::temp_dir()` + uuid subdirs (no TestHome needed):
  - `writes_file_with_0600_and_no_temp_left` (unix): assert content equals the input, `mode & 0o777 == 0o600`, and that no entry in the parent starts with `.<name>.tmp-`.
  - `replaces_existing_file_atomically`: write "a" then "b" and assert "b".
  - `creates_missing_parent_with_0700` (unix).
  - `ensure_private_dir_tightens_existing_0755` (unix): chmod an existing dir to 0755, call it, assert 0700.
  - `writes_through_symlink_and_preserves_link` (unix): create a target file and symlink `link → target`, `write_private_file(link, b"x")`, then assert `symlink_metadata(link).file_type().is_symlink()` and that the target content is `"x"`.
  - `rename_retry_recovers_after_sharing_violation`: a closure that fails twice with `io::Error::from_raw_os_error(32)` and then succeeds, with retries=5 and delay=0 → Ok, and the closure was called 3 times.
  - `rename_retry_gives_up_after_retries`: a closure that always returns `PermissionDenied`, with retries=5 → Err, called exactly 6 times.
  - `rename_retry_does_not_retry_other_errors`: `NotFound` → Err after 1 call.
- [ ] **Step 2: Run them and confirm they fail.** Run `cd src-tauri && cargo test secure_fs`. Expected: compile error / FAIL.
- [ ] **Step 3: Implement** per §3.3 steps 1–6.
  - The temp name is `.{file_name}.tmp-{pid}-{16 hex}`, with the hex from `rand::rng().fill_bytes`.
  - Use `std::os::unix::fs::{OpenOptionsExt, PermissionsExt}` behind `#[cfg(unix)]`.
  - The parent-dir fsync is best effort: ignore its errors.
  - On any failure after the temp file is created, `let _ = fs::remove_file(&tmp)`.
- [ ] **Step 4: Run the tests and confirm they pass.** `cargo test secure_fs` → all PASS.
- [ ] **Step 5: Commit.** `git commit -m "feat: add atomic private file writer"`


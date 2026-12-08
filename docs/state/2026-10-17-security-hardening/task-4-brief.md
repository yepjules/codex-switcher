### Task 4: OAuth callback classification (§3.5)

**Files:**
- Modify: `src-tauri/src/auth/oauth_server.rs:255-330`
- Test: `src-tauri/src/auth/oauth_server.rs` `#[cfg(test)] mod tests`

**Interfaces:**
- Produces: `enum CallbackAction { Ignore(&'static str), Fail(String), Exchange(String) }` and `fn classify_callback(params: &HashMap<String, String>, expected_state: &str) -> CallbackAction`. Both are module-private.

- [ ] **Step 1: Write failing tests**, one per case:

  | Input | Expected |
  |---|---|
  | missing state, has `code` | `Ignore("State mismatch")` |
  | wrong state + `error=access_denied` | `Ignore("State mismatch")` |
  | missing state + `error` | `Ignore` |
  | right state + `error=x&error_description=y` | `Fail` containing "x" |
  | right state + `code=abc` | `Exchange("abc")` |
  | right state + empty `code` | `Fail("Missing authorization code")` |
  | right state, neither | `Fail("Missing authorization code")` |

- [ ] **Step 2: Run them and confirm they fail.** `cargo test classify_callback` → FAIL.
- [ ] **Step 3: Implement** `classify_callback`, then replace the inline error/state/code block in `handle_oauth_request` with a `match`:
  - `Ignore(body)` → respond 400 `body`, return `HandleResult::Continue`;
  - `Fail(msg)` → respond 400 with `"OAuth Error"` or `"Missing authorization code"` as today, return `HandleResult::Error`;
  - `Exchange(code)` → the existing exchange code.
  The state comparison stays a plain `==`; state isn't a long-lived secret and only needs to be unpredictable.
- [ ] **Step 4: Run the tests and confirm they pass.** `cargo test` PASS (including the existing `commands/oauth_tests.rs`).
- [ ] **Step 5: Commit.** `git commit -m "fix: ignore stray OAuth callbacks instead of aborting login"`


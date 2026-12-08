### Task 3: Shared HTTP client with timeouts (§3.6)

**Files:**
- Create: `src-tauri/src/api/http.rs`
- Modify: `src-tauri/src/api/mod.rs` (`pub mod http;`), `src-tauri/src/auth/oauth_server.rs:96`, `src-tauri/src/api/usage.rs:229,366,382`, `src-tauri/src/commands/account_stats.rs:222,262`, `src-tauri/src/auth/token_refresh.rs:290`

**Interfaces:**
- Produces: `pub fn http_client() -> &'static reqwest::Client` (a `OnceLock`). It panics only if the builder fails, which is impossible with these options; document that with `.expect("static reqwest config")`.

- [ ] **Step 1: Write the failing test** `http_client_is_singleton` in `http.rs`: `assert!(std::ptr::eq(http_client(), http_client()))`.
- [ ] **Step 2: Run it and confirm it fails.** `cargo test http_client` → FAIL.
- [ ] **Step 3: Implement** the builder with `.connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30))`. Replace each `reqwest::Client::new()` with `crate::api::http::http_client()` and adjust bindings to `&Client` (most call sites do `client.post(..)`, which works on `&Client`). Keep token refresh's per-request `.timeout(..)`.
- [ ] **Step 4: Run the tests and check acceptance.** `cargo test` PASS; `grep -rn 'Client::new()' src-tauri/src` → empty.
- [ ] **Step 5: Commit.** `git commit -m "fix: add connect and request timeouts to all HTTP calls"`


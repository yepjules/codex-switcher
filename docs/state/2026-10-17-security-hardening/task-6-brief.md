### Task 6: Web server authentication, limits and headers (§3.1, web side of §3.2)

**Files:**
- Modify: `src-tauri/src/web.rs`
- Modify: `src-tauri/src/bin/codex-web.rs`
- Modify: `src-tauri/Cargo.toml` (add `subtle = "2"`; the lockfile resolves 2.6.1)
- Modify: `src-tauri/Cargo.lock`. CI uses `--locked`. Run `cargo build` and commit the lockfile; the diff must be only the root package's new `"subtle"` dependency line.

**Interfaces:**
- Consumes: Task 5 command signatures.
- Produces:
  - `pub fn run_lan_server(host: &str, port: u16, token: String) -> anyhow::Result<()>`
  - `pub fn resolve_web_token(env_value: Option<String>) -> anyhow::Result<String>`: `None` → generate 32 random bytes as base64url; `Some(v)` → validate (≥32 chars, ≥8 distinct) or Err "CODEX_SWITCHER_WEB_TOKEN must be at least 32 characters with at least 8 distinct characters".
  - `fn authorize(headers: &[tiny_http::Header], token: &str) -> Result<(), (u16, &'static str)>`
  - `fn read_body_limited(reader: impl Read, content_length: Option<usize>, max: usize) -> Result<Vec<u8>, (u16, &'static str)>`
  - `fn parse_json_body(bytes: &[u8]) -> Result<Value, (u16, &'static str)>`: an empty or whitespace body gives `{}` (current behavior); invalid JSON gives `(400, "invalid JSON")`.
  - `async fn invoke_web_command(command: &str, payload: Value) -> Result<Value, (u16, String)>`: the `_` arm (unknown or removed commands) gives `(404, "Unsupported web command: …")`; command errors give `(400, msg)`. `handle_request` responds with that status.
  - `fn static_security_headers() -> Vec<Header>`
  - `const MAX_BODY_BYTES: usize`
  - Web arg structs: `ExportEncryptedArgs { passphrase: String }`; `UploadEncryptedArgs` gains `passphrase: Option<String>`.

- [ ] **Step 1: Write failing tests** in `web.rs` `#[cfg(test)] mod tests`, building `Vec<Header>` via `Header::from_bytes`. With `T` being a valid 43-char token:

  | Headers | Expected |
  |---|---|
  | no `Authorization` | `Err((401, _))` |
  | `Bearer wrong` | 401 |
  | `Bearer T` + `Content-Type: application/json` | Ok |
  | `Bearer T` + `Content-Type: text/plain` | 415 |
  | `Bearer T` + JSON + `Origin: http://evil.example` + `Host: 192.168.1.5:3210` | 403 |
  | `Origin: http://192.168.1.5:3210` + `Host: 192.168.1.5:3210` | Ok |
  | `Origin: HTTP://MyBox.local:3210` + `Host: mybox.local:3210` | Ok |
  | `Origin: null` | 403 |
  | `Origin` present, no `Host` | 403 |
  | no `Authorization` + `text/plain` + foreign `Origin` | 401 (token checked first) |

  `read_body_limited`:
  - `content_length = Some(MAX+1)` → 413 without reading (pass a reader that panics on read);
  - a streamed reader of MAX+1 bytes with `None` length → 413;
  - MAX bytes → Ok.

  `invoke_web_command`:
  - `"export_accounts_slim_text"`, `"add_account_from_file"` and `"nonexistent"` → `Err((404, msg))` with msg containing "Unsupported web command";
  - `parse_json_body(b"{not json")` → `Err((400, "invalid JSON"))`; `parse_json_body(b"  ")` → `Ok(json!({}))`;
  - `"export_accounts_full_encrypted_bytes"` with a short passphrase (inside a `TestHome`) → Err "at least 12".

  `static_security_headers()` contains CSP with `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY`.

  `resolve_web_token`:
  - `None` → length 43, base64url charset;
  - `Some("a".repeat(40))` → Err;
  - `Some(31 chars)` → Err;
  - `Some(valid 40-char mixed)` → Ok.
- [ ] **Step 2: Run them and confirm they fail.** `cargo test web::` → FAIL.
- [ ] **Step 3: Implement.**
  - `handle_request` for `POST /api/invoke/*` runs `authorize` → `read_body_limited` → JSON parse (400 on failure) → dispatch.
  - Every early return responds via `respond_json(status, {"error": msg})`.
  - Add `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` to `respond_json`; add `static_security_headers()` to `serve_file`.
  - Constant-time compare: `subtle::ConstantTimeEq`, with the length check folded in (compare `provided.as_bytes().ct_eq(token.as_bytes())`, which yields false on a length mismatch).
  - Remove the `export_accounts_slim_text` and `add_account_from_file` match arms, their imports, and the now-unused `FileImportArgs` struct (web.rs:~76-80); otherwise it's a dead-code warning.
  - `codex-web.rs`: `let token = resolve_web_token(std::env::var("CODEX_SWITCHER_WEB_TOKEN").ok())?;`, then pass it to `run_lan_server`.
  - In `run_lan_server`, print `Open: http://{display_host}:{port}/#token={token}`, where `display_host` is `localhost` if the host is `0.0.0.0`, followed by the line "Listening on all interfaces — replace localhost with this machine's LAN or tailnet address".
- [ ] **Step 4: Run the tests and confirm they pass.** `cargo test` PASS.
- [ ] **Step 5: Manual smoke.** Set up without echoing the token:
  - `pnpm build && (cd src-tauri && cargo build --bin codex-web)`
  - `T=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')`
  - Run the binary directly. Don't run it via `cargo run` under a fake HOME, because that would re-download crates. `HOME=$(mktemp -d) CODEX_SWITCHER_WEB_TOKEN="$T" CODEX_SWITCHER_WEB_PORT=3299 src-tauri/target/debug/codex-web >/dev/null 2>&1 &`, then `sleep 1`.

  Then run:
  - `curl -s -o /dev/null -w '%{http_code}' -XPOST localhost:3299/api/invoke/list_accounts` → `401`
  - the same with `-H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{}'` → `200`
  - the same with `-H 'Content-Type: text/plain'` → `415`
  - `export_accounts_slim_text` with auth → `404`
  - `curl -s -D - -o /dev/null localhost:3299/` (GET; the server answers HEAD with 405) includes `content-security-policy`

  Kill the server afterwards. Record the outputs in the task report.
- [ ] **Step 6: Commit.** `git commit -m "fix: require bearer token for LAN web API and harden responses"`


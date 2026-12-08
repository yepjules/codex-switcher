# Batch B review (Tasks 5–6): spec compliance and code quality

Scope: 257045f..0a1ece9 (97fc458 Task 5, 0a1ece9 Task 6). I read the review diff once. Outside the diff I looked only at: callers in `lib.rs` and `bin/codex-web.rs`, the `mutate_accounts` call sites, `auth/test_support.rs`, spec §3.1/§3.2/§4/§5, the Task 7 brief (to confirm frontend breakage is planned), and tiny_http 0.12.0 source (`request.rs`, `util/equal_reader.rs`, `common.rs`).
I did not re-run the suite. One focused localhost repro of the built `codex-web` binary (127.0.0.1:3377, temp HOME, token generated and never echoed) was run for finding I-1.

Line numbers: `account.rs:` / `web.rs:` lines are in the HEAD file (0a1ece9), taken from grep output or derived from the diff hunks.

---

## Part 1: Spec compliance

### Task 5: `src-tauri/src/commands/account.rs`

| Requirement | Status |
|---|---|
| Constants V1/V2 versions, iterations 210k/600k, MIN/MAX 100k/2M, MIN_PASSPHRASE_CHARS 12 | Present (account.rs ~:42-56) |
| `FULL_PRESET_PASSPHRASE` → `LEGACY_V1_PASSPHRASE` + §3.2 comment | Present. Wording "Read-only compatibility for v1 backups; never used for new exports" matches the spec intent |
| `encode_full_v2(store, pass, iters)`, 49-byte header as AAD via `Payload` | Present; AAD = `&out[..FULL_V2_HEADER_LEN]` |
| `decode_full`: size cap → len ≥ 5 → magic → dispatch | Present, in order |
| v1: len > 45, legacy key/210k, passphrase ignored | Present |
| v2: len > 49 → non-empty passphrase → iteration range → derive + AAD decrypt | Present, in brief order |
| other version → "Unsupported encrypted file version" | Present |
| `derive_encryption_key(.., iterations)` | Present (account.rs ~:707) |
| `validate_new_passphrase`: Unicode scalars, exact message | Present; uses `chars().count()` and `bail!("Passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")` |
| Export commands validate first; v2 always | Present (account.rs:277-294) |
| Import commands take `Option<String>` | Present (account.rs:298, :315) |
| Imports still persist via `mutate_accounts` (§3.4) | **Confirmed**: file :306, bytes :322, slim :262. No direct `save_accounts` |
| Tests (all 10 brief cases) | All present in `backup_tests`: round trip, wrong pass, None/"" missing, short pass + 12-ASCII + 12-scalar, v1 legacy None/"", iterations 50k/5M, in-range tamper, AAD binding, deadlock/real-import paths (4 accounts, re-import 0/1), truncation sweep incl. 45–49 → "invalid or truncated" |
| Minimal web.rs compile fix | Folded into Task 6's commit set; fine |

Missing: none. Extra: `decrypt_payload` helper and `FULL_V1/V2_HEADER_LEN` constants, both justified (DRY). Misunderstood: none.

### Task 6: `web.rs`, `bin/codex-web.rs`, `Cargo.toml`, `Cargo.lock`

| Requirement | Status |
|---|---|
| `run_lan_server(host, port, token)` | Present (web.rs:193) |
| `harden_config_permissions()` still called at the start of `run_lan_server` | **Confirmed** (web.rs:194-196) |
| `resolve_web_token`: None → 32 bytes base64url; Some → ≥32 chars, ≥8 distinct, exact error text | Present |
| `authorize(&[Header], &str) -> Result<(), (u16, &'static str)>`; order token 401 → Origin 403 → CT 415 | Present. Constant-time `ct_eq` with the length folded in. Origin rules: null / missing Host / authority mismatch, ASCII case-insensitive |
| `read_body_limited`: CL > max → 413 without reading; `take(max+1)` → 413 | Present in our code, **but see I-1**: tiny_http drains the unread body on drop |
| `parse_json_body`: whitespace → `{}`; invalid → `(400, "invalid JSON")` | Present |
| `invoke_web_command -> Result<Value, (u16, String)>`: `_` → 404, errors → 400; `handle_request` uses the status | Present |
| Every early return answers via `respond_json(status, {"error": msg})` | Present (`respond_error`, web.rs) |
| `respond_json` + nosniff + no-store; `serve_file` + static headers; CSP string verbatim from §3.1 | Present; CSP matches spec line 71 exactly |
| Remove slim-export and file-import arms, their imports, `FileImportArgs` | Present |
| `ExportEncryptedArgs { passphrase }`; `UploadEncryptedArgs.passphrase: Option<String>` | Present |
| codex-web.rs `resolve_web_token(env.ok())?` → `run_lan_server` | Present |
| Startup print `Open: http://{display_host}:{port}/#token=…` + all-interfaces line | Present; the reminder prints only for 0.0.0.0, which matches spec §3.1 |
| `subtle = "2"`; lockfile diff is exactly one `"subtle"` line | Confirmed in the diff |
| Tests: full authorize table, body limits, 404s, invalid/blank JSON, short export pass, static headers, token resolution | All present |
| Manual smoke | ⚠️ Reported, not re-verified by me. It ran on 127.0.0.1, not the default 0.0.0.0, so the 0.0.0.0 print branch was not exercised. This is a reasonable safety deviation |

Missing: none. Extra: `find_header`, `respond_error`, the `CommandFailure` enum, a 415 test for a missing Content-Type, and a valid-JSON parse case. All of these are fine. Misunderstood: none.

Changed signatures: `lib.rs:80-81` registers the two Tauri file commands through `generate_handler!`, so it compiles unchanged. The frontend still calls the old argument shapes until Task 7, which the Task 7 brief covers. No other Rust callers exist.

⚠️ Not verifiable read-only: the claim that the clippy count is 34 (baseline), and the 104-pass test count.

**Spec verdict: COMPLIANT.** No missing, extra or misunderstood items.

---

## Part 2: Code quality

### Critical
None introduced by this diff.

### Important

**I-1 (pre-existing, not a regression, out of task scope; confirmed by repro). One unauthenticated request with a huge `Content-Length` aborts `codex-web`.** Location: web.rs `handle_request` (all routes), and the 413 path in `read_body_limited` (web.rs ~:155-172). Root cause: in tiny_http 0.12.0, `util/equal_reader.rs:66-86` `impl Drop for EqualReader` drains the unread body with `vec![0; remaining_to_read]`, which uses the client-declared size. Our code never reads the body on the 401 and Content-Length-413 paths. That is what the spec asks for, but `Request` is then dropped inside `respond()`, and the drop allocates.
- Repro: `POST /api/invoke/list_accounts` with `Content-Length: 9223372036854775807` and no auth. The server returned 401, then died with `memory allocation of 9223372036854775807 bytes failed` / `Abort trap: 6`. The same happens with `GET /api/health`, so it is pre-existing on every route, independent of this diff.
- Moderate declared sizes (for example 1 TB) instead pin the single-threaded server in a blocking drain until the client disconnects.
- Effect: the spec §3.1 goal of 413 "without reading" holds only at our layer. Memory and liveness are not actually bounded against an unauthenticated LAN client.
- There is no in-crate fix, because `extract_reader_impl` is private and `respond` consumes `self`.
- Recommended new ticket: vendor-patch tiny_http through `[patch.crates-io]`, following the repo's existing `vendor/tray-icon` precedent. The patch would make the drain loop use a fixed 8 KiB buffer, and optionally abandon the drain (close the connection) past a cap. Alternatively, replace tiny_http.
- Not blocking for this task gate: Task 6 satisfies its letter, and the fix is a different scope (a dependency patch). Flag it for the whole-branch review and the PR notes.

### Minor

- **M-1 (plan-mandated).** account.rs:~997-1035, `imports_run_under_store_lock_without_deadlock`. With `flavor = "current_thread"` and a synchronous `std::sync::Mutex`, a re-entrancy deadlock blocks the only thread. The `tokio::time::timeout(20s)` future is then never polled, so the test hangs instead of failing with "imports deadlocked". It still detects a deadlock (as a hang or CI timeout), and it does exercise the real import paths and the merge counts. A watchdog thread, or `spawn_blocking` plus a timeout, would make the failure mode explicit, but `TestHome` is thread-local, which complicates that.
- **M-2.** web.rs `static_security_headers` (~:182-192). `filter_map(|..| header(..).ok())` silently drops a header that fails to construct. The inputs are constants and `static_headers_present` would catch a drop, so the practical risk is nil. Still, it is a swallowed error in a security path; prefer `.expect("static header")` or returning `anyhow::Result<Vec<Header>>`.
- **M-3.** web.rs `dispatch_command` / `CommandFailure` (~:283-385). Errors reach `CommandFailure::Failed` two ways: `?` through `From<String>` inside the arms, and the trailing `result.map_err(CommandFailure::Failed)`. It works, but it is indirect. A simpler shape: check the command name against the known set first and return 404, then run the arms as a plain `Result<Value, String>` mapped to 400. Or drop the enum and return `(u16, String)` directly with a small `fail400` helper.
- **M-4.** web.rs `authorize`, Content-Type check (~:143-150). `starts_with("application/json")` also accepts `application/jsonp` and `application/json-seq`. This is spec-literal and harmless, because the token check comes first and any non-simple type still forces a preflight. If tightened, compare the media type before `;`.
- **M-5.** web.rs, 401 response. There is no `WWW-Authenticate: Bearer` header (RFC 7235 §3.1). Only cosmetic for this client.
- **M-6.** web.rs `run_lan_server` (~:207-213). `display_host` maps only `0.0.0.0`. A `::` bind prints an invalid `http://:::port/` URL, and `format!("{host}:{port}")` also mishandles IPv6 for binding. This is pre-existing and an edge case.
- **M-7.** account.rs:277-294, export/import commands. PBKDF2 at 600k iterations (up to 2M on import) runs inline on the async executor. In Tauri this blocks a tokio worker for roughly 0.3–1 s in release builds. In the web server it is serialized anyway. `tokio::task::spawn_blocking` would be more idiomatic. The pattern predates this diff (210k before), so this is not a regression.
- **M-8.** Tests.
  - `token_resolution` (web.rs tests) never checks the exact 32-char / 8-distinct boundary as Ok, or 32 chars with 7 distinct as Err. The "low diversity" case only uses `"a"×40`. An off-by-one (`<=`) would go undetected.
  - `v2_header_tamper_fails` changes the iteration count, which also changes the derived key, so it does not isolate the AAD. This is mitigated by the separate `v2_header_is_bound_as_aad` test, and the case is plan-mandated.
  - `backup_tests` re-imports `chacha20poly1305::aead::Payload` and web tests re-import `std::io::Read`, although both are already reachable through `use super::*`. Harmless.
- **M-9.** There is no socket-level test that `handle_request` actually calls `authorize` → `read_body_limited` → `parse_json_body`. The wiring is clear in the code and covered by the reported smoke test (401/200/415/404/400). Acceptable for this scope.

### Quality checklist
- **Separation:** good. Pure gate functions are separate from I/O, and crypto helpers are factored out (`decrypt_payload`, header-length constants).
- **Error handling:** every `/api/invoke/*` branch answers with a JSON status. Static-file read errors still fall through to tiny_http's implicit 500 on drop (pre-existing). There are no swallowed errors apart from M-2. Passphrase and token values never appear in error strings. The token is printed to stdout only, which spec §3.1 allows.
- **DRY:** good. M-3 is a small readability point.
- **Edge cases:** the truncation sweep covers every slice boundary, the iteration range is enforced before PBKDF2, and the constant-time compare handles length mismatch. The body cap is correct at our layer (I-1 is library-level).
- **Tests verify real behavior:** yes. Each would fail on the corresponding defect: slicing before the length check panics; a missing AAD fails the binding test; a wrong gate order fails the token-first test; an eager body read panics through `PanicReader`.
- **Idiom fit:** matches the existing code style.

**Task quality verdict: Approved** (task-scoped). I-1 is pre-existing, a library defect and out of scope. It is escalated as a new ticket and a whole-branch/PR note, not a fix in this batch.

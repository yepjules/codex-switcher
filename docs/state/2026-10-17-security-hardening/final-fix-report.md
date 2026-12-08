# Final fix wave report — security-hardening (2fe876e..f3aa7b1)

Date: 2026-10-17. Scope: I-1, m-1, m-2, m-3, m-4 from `final-gap-analysis.md`, plus README note (m-5 doc mitigation).

## Commits

| SHA | Message |
|---|---|
| 6d54026 | fix(web): stop idle request bodies from stalling codex-web and close desynced connections |
| f3aa7b1 | ci: use exact release versions in action pin comments |

Not pushed. No Co-Authored-By/attribution lines. No new crates.

## Item 1 — I-1 (+ m-4)

### a. Socket timeouts (vendored tiny_http)
- `vendor/tiny_http-0.12.0/src/connection.rs:98` `Connection::set_timeouts` (TCP and Unix sockets, read + write).
- `vendor/tiny_http-0.12.0/src/lib.rs:130` `pub const DEFAULT_SOCKET_TIMEOUT = 10 s`.
- `lib.rs:209` `Server::http_with_timeout(addr, Duration)` and `lib.rs:267` `Server::from_listener_with_timeout(...)`. `from_listener` delegates with the default, so `Server::http` (web.rs and oauth_server.rs) gets 10 s timeouts without API changes.
- `lib.rs:323` the accept loop calls `sock.set_timeouts(Some(socket_timeout))` first thing.

### b. Handler pool (web.rs)
- `src-tauri/src/web.rs:208` `HANDLER_THREADS = 4`. `web.rs:265` `spawn_request_handlers(Arc<Server>, Arc<Runtime>, Arc<PathBuf>, Arc<str>, count)`: each thread loops `server.incoming_requests()`. `run_lan_server` (`web.rs:228`) keeps `harden_config_permissions()` and the startup printing, then joins the workers. The shared tokio multi-thread `Runtime` is `Sync`, and `block_on(&self)` is called from several threads. Store and auth state are behind the existing std Mutexes.
- Tests use the same `spawn_request_handlers` (production loop), not a copy of it.

### Beyond the brief (needed for a real fix)
- **Off-thread drain**: `vendor/.../src/request.rs:500`. In `Drop for Request`, when `body_length > 0`, the body reader is moved to a short-lived `tiny-http-drain` thread and dropped there. If the spawn fails, it is dropped inline. Why: with only (a)+(b), 4 idle sockets would stall all 4 handler threads for 10 s, over and over. Now a handler thread never blocks on a client's unsent body. The connection's own tiny_http thread still waits for the drain before it reads the next request, so ordering is unchanged.
- **Drain time budget**: `vendor/.../src/util/equal_reader.rs:78-128`. On top of the 16 MiB byte budget, a 10 s total deadline (`DRAIN_DEADLINE`) applies. Per-read socket timeouts alone don't stop a 1-byte-per-9-s trickle.

### c. m-4: no connection reuse after an incomplete drain
- `equal_reader.rs`: `EqualReader` carries `poison: Arc<AtomicBool>`. `drop` sets it when the declared size is over the budget (nothing read), or when the drain stops early (error/timeout, EOF, deadline). The flag is set inside `Drop::drop`, before the inner `SequentialReader` field is dropped and hands the socket reader to the next request. The connection therefore always sees the flag before it can read again.
- `vendor/.../src/client.rs:17-40` adds a `GuardedReader` around the connection's `BufReader<RefinedTcpStream>`. Once poisoned, every read returns `ConnectionAborted`, so `ClientConnection::next` returns `None` (the existing silent-close path, with no response written) and the socket closes. `client.rs:62` holds the shared flag, and it is passed into `new_request` (`request.rs` signature gains `poison`; `test.rs` updated).
- Adjacent same-class bug, also fixed: `client.rs:295`. A `Transfer-Encoding` (chunked) body is never drained upstream, so an unread chunked body desyncs the same way. Such requests now set `no_more_requests`, which closes the connection after the response.
- Documented in `src-tauri/Cargo.toml` `[patch.crates-io]` comment (lines 54-59), one line per patched area.

### d. Socket-level tests (web.rs tests, real handler pool on 127.0.0.1:0, token `T`)

| Test | Covers | RED evidence (before vendor patch, with pool already in place) | GREEN |
|---|---|---|---|
| `idle_declared_body_does_not_stall_other_clients` (`web.rs:913`) | (i): 5 (> pool size) unauth `POST` with `Content-Length: 2000000`, no body, sockets held open; health on a new connection must be 200 in < 3 s | FAILED: panicked at the 401 assert for the 5th attacker (all 4 handlers blocked in drain, so the 5th request was never served) | ok |
| `huge_content_length_does_not_crash_server` (existing, now on the pool) | (ii): `u64::MAX` / `i64::MAX` Content-Length gives 401, server alive | n/a (already passing) | ok |
| `socket_gate_rejects_missing_token_and_wrong_content_type` (`web.rs:1017`) | (iii): no token gives 401; token + `text/plain` gives 415, over a real socket | not run RED (gate logic pre-existing) | ok |
| `oversized_declared_body_closes_connection_instead_of_parsing_it` (`web.rs:941`) | (iv-b): `Content-Length: 20000000` + pipelined `GET /api/health` in one write. Expect 401 only, no 200, connection closed, new connection still served | FAILED: output `{"error":"unauthorized"}HTTP/1.1 200 OK`, i.e. the smuggled request was answered | ok |
| `partial_body_then_reuse_closes_connection` (`web.rs:963`) | (iv-a): in-budget `Content-Length: 2000` with 10 bytes sent, 401 read, then `GET /api/health` on the SAME socket. Expect no HTTP response and the connection closed; new connection gets 200. Uses `Server::http_with_timeout(.., 500 ms)` | Compile-RED (API absent). Behaviour pre-patch is the I-1 hang (drain never returns) | ok (~0.5 s) |
| `complete_body_keeps_connection_usable` (`web.rs:992`) | Control: a fully sent 2000-byte body still allows keep-alive reuse (health 200 on the same socket) | n/a | ok |

Vendored unit test `util::equal_reader::tests::poisons_only_when_body_not_fully_consumed` (fully drained: not poisoned; short stream: poisoned; over budget: poisoned). tiny_http is a non-workspace path dep with dev-deps missing from the lockfile, so `cargo test -p tiny_http` refuses to run it. It was run once in a scratch copy with dev/ssl deps stripped (`cargo test --offline --lib`): 10 passed, including the existing `test_limit` / `test_not_enough`. It is not part of the repo gate.

The web test module was run 5 times in a row: 21/21 each time, about 0.5 s.

## Item 2 — m-1 token charset + IPv6 display
- `web.rs:99-117` `resolve_web_token`: an env value with any char outside `[A-Za-z0-9._~-]` is rejected with "CODEX_SWITCHER_WEB_TOKEN may only contain the characters A-Z a-z 0-9 . _ ~ - (no spaces, newlines or other symbols)". The value is never echoed, and nothing is trimmed. Length/diversity checks are unchanged.
- `web.rs:211` `bind_address`: IPv6 literals are bracketed for `ToSocketAddrs`. Adjacent bug: `CODEX_SWITCHER_WEB_HOST=::` previously built `:::3210`, which cannot bind. `web.rs:220` `display_host`: `0.0.0.0`, `::` and `[::]` print `localhost` plus the all-interfaces reminder; other IPv6 literals print in `[brackets]`.
- Tests: `env_token_charset_is_restricted_and_not_echoed` (`+ & # % space \n / = é` rejected, error doesn't contain the value, `.-_~` accepted) and `startup_url_host_formatting`. Written after the fix, so no RED run.
- README env-var line now states the charset.

## Item 3 — m-2 static 404
- `web.rs:454-483`: `sanitize_path` failure, and `fs::read` failure in `serve_file` (`web.rs:500-507`, logged to stderr), both go to `respond_not_found` (404 `text/plain` with CSP, nosniff, Referrer-Policy and X-Frame-Options) instead of `Err`, which had produced tiny_http's bare 500.
- Test: `invalid_static_path_is_404_with_security_headers` (`GET /a/../b` gives 404 + CSP + nosniff). Pre-fix behaviour (bare 500) per gap analysis m-2; no RED run.

## Item 4 — m-3 pin comments (SHAs unchanged)
Resolved with `gh api --paginate repos/<o>/<r>/tags`, matching `.commit.sha`:

| Action | Pinned SHA | Old comment | Exact tag(s) at SHA | New comment |
|---|---|---|---|---|
| actions/checkout | 11d5960a326750d5838078e36cf38b85af677262 | v4 | v4.4.0, v4 | v4.4.0 |
| actions/checkout | fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 | v5 | v5.1.0, v5 | v5.1.0 |
| actions/setup-node | 49933ea5288caeca8642d1e84afbd3f7d6820020 | v4 | v4.4.0, v4 | v4.4.0 |
| actions/setup-node | 949feb2413d6458794dcd2491c4babbbce0c15c1 | v7 | v7.1.0, v7 | v7.1.0 |
| pnpm/action-setup | b906affcce14559ad1aafd4ab0e942779e9f58b1 | v4 | v4.3.0, v4 | v4.3.0 |
| tauri-apps/tauri-action | 84b9d35b5fc46c1e45415bdb6144030364f7ebc5 | v0 | v0.6.2, v0.6, v0, action-v0.6.2 | v0.6.2 |
| dtolnay/rust-toolchain | b725eda525362e7cf34af9a7243cac1e3f01a7ec | stable | no tag; equals `stable` branch head | stable (unchanged) |

SHA integrity check: `git diff -U0 .github` with comments stripped shows every `uses:` line appearing an even number of times (identical +/- pairs), so only comments changed.

## Item 5 — README
`README.md` LAN section, after the cleartext warning: if a reverse proxy (e.g. `tailscale serve`) rewrites `Host`, browser requests can get `403` from the Origin check; use the direct tailnet address or an SSH tunnel.

## Gates (fresh, after final edits)

| Gate | Result |
|---|---|
| `cd src-tauri && cargo test --locked` | lib: 115 passed, 0 failed, 1 ignored (was 107 before this wave); other targets 0 tests |
| `cargo clippy --all-targets 2>&1 \| grep -c '^warning'` | 34 (baseline 34). No clippy warnings point at web.rs or vendor/tiny_http. |
| `pnpm exec tsc --noEmit` | ok |
| `pnpm build` | ok (built in 721 ms) |
| `node --experimental-strip-types --test tests/*.test.ts` | 32 tests: 31 pass, 0 fail, 1 skipped |
| `rustfmt --edition 2021 src/web.rs` | applied (other pre-existing fmt diffs in auth/mod.rs, oauth_tests.rs, tray.rs left alone, out of scope) |

## Manual smoke (debug `codex-web`, temp HOME, generated token never printed, 127.0.0.1:38919)
Script: scratchpad `smoke.py`. Server stdout went to a scratch file, which was emptied afterwards.

| Step | Status |
|---|---|
| GET /api/health before attack | 200 |
| 6 attacker sockets: unauth POST, `Content-Length: 2000000`, no body, held open | 401 ×6 |
| GET /api/health on a new connection during attack | 200 in 0.000 s |
| Authenticated POST /api/invoke/list_accounts during attack | 200 |
| GET /api/health 11 s later, attackers still open | 200 |
| Server | killed (SIGKILL, exit -9) |

## Concerns / residuals
1. **Slow-reading clients on large static responses**: the write timeout is per `write` call, not total. A client that reads a large unauthenticated static asset (the JS bundle) very slowly can hold one handler thread for a long time; 4 such clients would occupy the pool. Fixing that needs a total response deadline. Not addressed; lower practical impact than I-1.
2. **Header slowloris** is pre-existing and unchanged in kind. Header reads run on tiny_http's per-connection pool threads, not the handler pool, and each read is now bounded at 10 s, but there is no total header deadline and no per-IP connection cap.
3. **Lingering close**: a poisoned connection closes with unread bytes possibly in the receive buffer, so the OS may send RST and a client may lose the already-written response (e.g. a 413 for an authenticated oversize upload). This is intended for hostile cases; legitimate clients only hit it on 413 for bodies over 16 MiB, or when they stall mid-body.
4. **Idle keep-alive connections** now close after 10 s idle. Browsers reconnect transparently. On macOS/Linux the timeout surfaces as `WouldBlock`, so no unsolicited 408 is sent; the connection just closes.
5. One `tiny-http-drain` thread is spawned per request with a non-empty body, short-lived when the body was read. It is bounded by the 10 s deadline plus one 10 s read timeout under attack (at most ~20 s each).
6. **The vendored unit test is not in the repo gate** (tiny_http dev-deps not resolvable as a path dep); it was verified in a scratch copy only.
7. **Not covered by the brief, still open from the gap analysis**: m-5 needs a live `tailscale serve` smoke (README note only), m-6 needs a PR/spec note, and m-7 covers ledger hygiene, the PR body draft and the SC9 runtime CSP check.

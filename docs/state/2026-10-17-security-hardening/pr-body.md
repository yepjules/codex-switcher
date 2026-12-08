## Summary

Security hardening from a verified audit of codex-switcher. This PR closes audit findings A1–A6, A9–A11, A15 and A17:

- **A1 — LAN web mode (`codex-web` / `pnpm lan`) now requires a bearer token.** The server still binds `0.0.0.0` on purpose. Each launch prints `http://…/#token=…`. The gate checks, in order:
  1. token (constant-time compare)
  2. Origin (`null`, missing Host, or mismatch → 403)
  3. `Content-Type: application/json` (otherwise 415)
  4. body cap (12 MiB → 413)
  5. JSON parse (400)

  Unknown and removed commands return 404. `export_accounts_slim_text` and `add_account_from_file` are no longer reachable over HTTP. Static and JSON responses carry CSP, `nosniff`, `no-referrer`, `DENY` and `no-store`.
- **A1/A11 — tiny_http vendored and patched** (`src-tauri/vendor/tiny_http-0.12.0`, via `[patch.crates-io]`), so no request can crash or stall the server:
  - Upstream allocated `vec![0; Content-Length]` when dropping an unread body, so one unauthenticated request crashed `codex-web`.
  - An idle declared body stalled the single handler thread.

  The fix drains bodies with bounded buffers and time limits, sets socket timeouts, adds a handler pool, and closes any connection whose body was not fully drained (no desync or smuggling).
- **A2 — backups v2 need the user's passphrase** (at least 12 characters).
  - Crypto: PBKDF2-SHA256 with 600k iterations, accepted range 100k–2M; XChaCha20-Poly1305 with the 49-byte header bound as AAD; key derivation runs on `spawn_blocking`.
  - Old v1 `.cswf` files still import with the passphrase left blank.
- **A3 — secret files are written atomically.** Every write goes to a temp file (created 0600 when it is made, no chmod window), then fsync and rename. A symlinked target is resolved, so the link survives. On Windows the rename is retried. `~/.codex-switcher` is tightened to 0700, and existing installs are hardened at startup.
- **A9 — one store-mutation choke point.** All changes go through `mutate_accounts`, a std mutex that is never held across `.await`; the auth lock is always taken first. `save_accounts` is now private. `delete_account` now takes the auth lock too.
- **A10 — stray OAuth callbacks are ignored.** A request with a bad or missing `state` gets a 400 and the login keeps waiting.
- **A11 — shared HTTP client** with a 10 s connect timeout and a 30 s total timeout.
- **A6 — strict production CSP** (`freezePrototype`; `devCsp: null`). The tray's inline `<style>` moved into a bundled CSS file, so Tauri adds no style nonce that would disable `'unsafe-inline'` for React style attributes.
- **A4/A5/A15 — CI hardening:**
  - every action pinned to a commit SHA, with an exact-version comment
  - workflow inputs passed through `env:` and validated against a tag regex
  - random heredoc delimiter
  - `permissions: {}` by default, `contents: write` only on the release job
  - `persist-credentials: false`
  - Dependabot for actions
  - `packageManager: pnpm@10.34.7`, so `allowBuilds` is honored; `--frozen-lockfile` everywhere
- **A17 — Windows:** shortcuts open through absolute `%SystemRoot%\explorer.exe` instead of `cmd.exe /C start`.

Docs: README covers the LAN token, the cleartext/history caveats, reverse proxies that rewrite Host, and backup passphrases (re-export and delete old v1 files). The spec and plan are in `docs/superpowers/`.

## Behavior changes for users

- LAN web mode: open the printed `#token=` URL. Plain `http://host:3210/` gives "Web access token missing or invalid". The optional `CODEX_SWITCHER_WEB_TOKEN` must be at least 32 characters, with at least 8 distinct, using only `[A-Za-z0-9._~-]`.
- Slim export is unavailable in web mode; use the encrypted full backup.
- Full backup export asks for a passphrase, and import asks for it too. Leave it blank for old backups.

## Verification (HEAD f3aa7b1; b50599c only adds rustfmt fixes and drops vendored crates from the CI format check)

**Test runs**
- `cargo test --locked`: 115 passed, 0 failed, 1 ignored.
- `cargo clippy --all-targets`: 34 warnings, the same as base c357686.
- `pnpm exec tsc --noEmit`: clean. `pnpm build`: OK.
- Node tests: 31 pass, 0 fail, 1 skip (the skip already existed).

**Success criteria → evidence**
- **SC1/SC2:** `web::tests` `authorize_*` cover the token, Origin, Content-Type, body cap and JSON paths. Socket-level tests cover 401 and 415. Live smoke results: 401 / 200 / 415 / 404 / 400.
- **SC3:** `invoke_web_command` returns 404 for the two removed commands (tests).
- **SC4:** `backup_tests`: v2 round-trip; wrong or empty passphrase; short passphrase; v1 legacy import; iteration bounds; header tamper; AAD binding; truncated input never panics.
- **SC5:** `secure_fs` tests check 0600 files, 0700 dirs (including tightening an existing 0755 dir), symlinks and the retry. `harden_config_permissions` tests cover existing installs.
- **SC6:** `concurrent_mutations_do_not_lose_writes` (16 threads; fails 3/3 runs when the lock is removed); deadlock tests use a watchdog that can fail; real import paths run under the lock.
- **SC7:** the `classify_callback` tests cover every branch.
- **SC8:** shared client with timeouts. Socket regression tests:
  - an idle declared body doesn't block other clients
  - a `u64::MAX` Content-Length still gets a response and the server stays up
  - a connection is not reused after an undrained body

  Live smoke: 6 idle attacker sockets each got 401, while a new connection's health check returned 200 immediately and authenticated calls still worked.
- **SC9:**
  - Build: the CSP is present, and `dist/*.html` contains no inline `<style>` or `<script>`.
  - Runtime on macOS: the main window, tray quota bars and passphrase modal all render under the production CSP (see Not verified for scope).
- **SC10:** grep found no `${{ }}` inside `run:` blocks and no unpinned `uses:`; YAML parses; `pnpm install --frozen-lockfile` on pnpm 10.34.7 leaves the lockfile unchanged.
- **SC11:** `open_windows_shortcut` uses absolute `explorer.exe` and treats a successful spawn as success.

## Not verified

- **Desktop production build at runtime (CSP render check): done on macOS** with the release bundle (`pnpm tauri build --bundles app`, updater artifacts off), installed at `/Applications/Codex Switcher.app` and signed in with 2 real accounts.
  - The main window renders fully styled, the scripts run, and IPC works.
  - Inline `style` attributes work: the token-activity bar heights and the weekly-limit bar widths.
  - The **tray popup** renders with correct quota-bar widths (48% / 100%), which confirms the tray-CSS move.
  - The **backup passphrase modal** renders with masked inputs. "Passphrase must be at least 12 characters" appears inline, and Export stays disabled. It was cancelled; nothing was exported.
  - Not checked at runtime: Linux and Windows webviews.
- **Windows:** not compiled locally (no `rustup` on the build machine). CI's `Platform compile (windows-latest)` passes on b50599c, but the shortcut launcher has not been tested at runtime.
- **`tailscale serve` (or another proxy) rewriting the `Host` header:** not tested. If it does, browsers get 403; the README tells users to use the direct tailnet address or an SSH tunnel instead.

## Follow-ups and known limitations

- **A16, deferred:** `tauri.conf.json` updater endpoint still points at upstream `Lampese/codex-switcher`, so auto-update would replace this fork's build with upstream's signed binary. Pointing it elsewhere needs the owner's own signing key and release channel.
- **Lock scope:** the store lock only works within one process. Running `codex-web` and the desktop app at the same time against the same `~/.codex-switcher` is not serialized.
- **Recommended repo settings:** a protected `release` environment, with required reviewers, holding `TAURI_SIGNING_PRIVATE_KEY` and its password.
- **Divergences from the spec, kept on purpose:**
  - `mutate_accounts` saves only when the serialized store changed (avoids rewriting the file on read-mostly paths).
  - The release tag regex is stricter than the spec's.
  - `dtolnay/rust-toolchain` is pinned to the head SHA of its `stable` branch.
- **Residual LAN-server limits:**
  - a client reading a large static file very slowly can tie up a handler thread, because the write timeout applies per write;
  - an abruptly closed connection can occasionally lose a legitimate 413 response.
- **Out of this repo's scope:** the pipeline-skill audit findings (A7, A8, A12–A14).

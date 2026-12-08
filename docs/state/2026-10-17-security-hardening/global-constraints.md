# Global constraints (verbatim from plan + spec)

- Worktree only: /Users/jules/codex-review-pipeline-v6-parallel/codex-switcher/.claude/worktrees/security-hardening, branch security-hardening. No push, no main.
- Commits: conventional prefixes. No Co-Authored-By / attribution lines.
- No new crates except `subtle` (direct dep; already in Cargo.lock at 2.6.1). No new npm deps.
- Rust gates: `cargo test` passes; `cargo clippy --all-targets` no new warnings vs base (base = 34 warnings).
- TS gates: `pnpm exec tsc --noEmit`, `pnpm build`, every tests/*.test.ts via `node --experimental-strip-types --test`.
- Never print/log/commit token, passphrase, refresh-token values. Legacy v1 constant stays in source only.
- MAX_BODY_BYTES = 12 * 1024 * 1024
- KDF: 600_000 iterations; accepted range 100_000..=2_000_000; v2 header 49 bytes (4+1+4+16+24) passed as AEAD AAD; v1 header 45 bytes.
- Minimum passphrase 12 Unicode scalars; error text exactly "Passphrase must be at least 12 characters".
- HTTP client: connect 10 s, total 30 s.
- Windows rename: 1 attempt + up to 5 retries × 50 ms on PermissionDenied / raw OS error 32.
- Env token: ≥32 chars, ≥8 distinct.
- Unix modes: files 0600; ~/.codex-switcher 0700 (tightened even if existing); never chmod ~/.codex.
- Store lock: std::sync::Mutex; AUTH_OPERATION_LOCK may be held while taking STORE_LOCK, never reverse; STORE_LOCK never held across .await; save only when serialized store changed; save_accounts private.
- Web gate order: token (401) → Origin (null / missing Host / mismatch → 403, case-insensitive) → Content-Type application/json (415) → Content-Length/streamed cap (413) → invalid JSON (400). Unknown/removed commands → 404. Token is the CSRF/rebinding control.
- OAuth: bad/missing state → 400 constant "State mismatch" + continue; state ok + error → Fail; state ok + code → Exchange; state ok + neither/empty code → Fail "Missing authorization code".
- Spec: docs/superpowers/specs/2026-10-17-security-hardening-design.md (binding authority).

# Handoff: codex-review-pipeline security audit + codex-switcher hardening

## Snapshot
- Written: 2026-10-19 14:33 EDT. The chat ran from 2026-10-16 23:34 EDT to 2026-10-19.
- Status: **complete**. The codex-switcher hardening is merged. Pipeline-skill findings are deliberately left open.
- Nothing is running: no agents, servers or watchers.
- Ledger coverage: **partial**. The evidence ledger at `~/.agents/session-closeout-data/claude/c5ba3c82-…` holds only 6 events (hooks were installed late). The facts below come from live git/gh/filesystem checks on 2026-10-19 plus the transcript.

## Objective, scope, and authority
- **Request:** a security audit of `/Users/jules/codex-review-pipeline-v6-parallel`.
- **Then:** on a `security-hardening` worktree, write a superpowers spec and plan; run an aim review and ≤5 gap reviews; implement with coder, code-quality reviewer and auditor subagents; run a post-implementation gap analysis and fix what it finds; commit; open a PR.
- **Added later:** install the built app, verify it, and merge.
- **Scope:** codex-switcher only, because it is the only git repo here (fork `yepjules/codex-switcher`, upstream `Lampese/codex-switcher`). The parent pipeline folder is not under git.
- **Authority used, all one-time and now expired:** pushing the branch, opening PR #1, the merge (merge commit; the user named yepjules, not upstream), installing to `/Applications`, and full-screen control for UI verification.

## Verified current state (live, 2026-10-19)
- **PR:** https://github.com/yepjules/codex-switcher/pull/1 is MERGED (2026-10-17T12:03:26Z) as merge commit `3dfb926` on `main`.
- **Local checkout:** `codex-switcher` is on `main` = `origin/main` = `3dfb926`.
- **Untracked here:** `docs/state/`, holding this handoff and the SDD workspace `2026-10-17-security-hardening/` (reviews, briefs, ledger, PR body).
- **Branch:** remote `security-hardening` is gone (GitHub 404). It was deleted after the merge, by the user or another session, not by this session.
- **Worktree:** `.claude/worktrees/security-hardening` was removed; `git worktree list` shows only main.
- **App:** `/Applications/Codex Switcher.app` (v0.2.20, built from branch HEAD b50599c, i.e. merged code) is installed. It is not running at closeout.

## Work completed and in progress
- **Done: audit report.** `/Users/jules/codex-review-pipeline-v6-parallel/docs/security/2026-10-16-security-audit.md`, findings A1–A17. A1 was downgraded to High after the user confirmed the `0.0.0.0` bind is intentional.
- **Done: spec and plan.**
  - Spec: `codex-switcher/docs/superpowers/specs/2026-10-17-security-hardening-design.md`, aim-reviewed.
  - Plan: `codex-switcher/docs/superpowers/plans/2026-10-17-security-hardening.md`, after 5 gap rounds with 9 → 3 → 3 → 3 → 2 findings. The cap was reached, never 0; every finding was fixed.
- **Done: implementation.** 4 batches plus 1 final fix wave, 17 commits in all. Each task was reviewed by a code-quality reviewer and an auditor, with scoped re-reviews after fixes. Findings closed: A1–A6, A9–A11, A15, A17.
  - The vendored, patched tiny_http (`src-tauri/vendor/tiny_http-0.12.0`) fixed an unauthenticated crash and stall.
- **Done: post-implementation gap analysis.** 125 implemented / 4 partial / 0 missing. The partial items were resolved by the final fix wave and the runtime checks.
- **Open, not started:** pipeline-skill findings A7, A8, A12, A13, A14 (parent folder, no git).
- **Open, needs your decision:** A16, updater endpoint. It still points at upstream `Lampese/codex-switcher`, so auto-update would install upstream's binary.

## Decisions and corrections
- The user corrected the audit: "all the zeroes are on purpose." The `0.0.0.0` bind stays; the fix is a bearer token, not a localhost bind.
- Main rulings (full list in `docs/state/2026-10-17-security-hardening/progress.md`):
  - Tasks were batched into 4 coder dispatches.
  - tiny_http was vendored, following the existing `vendor/tray-icon` precedent.
  - Tray styles moved to CSS instead of using `dangerousDisableAssetCspModification`.
  - pnpm is pinned to 10.34.7, because 11 and 12 rewrite the lockfile.
  - `mutate_accounts` saves only when the store changed.
  - The release-tag regex is stricter than the spec's.
  - Vendored crates are excluded from the CI rustfmt check.
- The PR was opened with `--repo yepjules/codex-switcher` so it could never target upstream.

## Artifacts and provenance
- **Code:** `yepjules/codex-switcher` `main` @ `3dfb926`.
- **SDD records, untracked:** `codex-switcher/docs/state/2026-10-17-security-hardening/`. Includes `pr-body.md` (the final PR text) and `final-gap-analysis.md`.
- **Audit:** `/Users/jules/codex-review-pipeline-v6-parallel/docs/security/2026-10-16-security-audit.md`, not under version control.
- **Built bundle:** `/Applications/Codex Switcher.app`, built with `pnpm tauri build --bundles app` and updater artifacts off.

## Verification evidence (runs from 2026-10-17)
- **Local gates on f3aa7b1:**
  - `cargo test --locked`: 115 passed / 0 failed / 1 ignored.
  - clippy: 34 warnings, equal to baseline.
  - `tsc`: OK. `pnpm build`: OK.
  - node tests: 31 pass / 1 skip that was already there.
- **CI on b50599c:** all 6 checks pass, including the Windows and macOS compiles.
- **Live smoke against `codex-web`:**
  - no token → 401; with token → 200; text/plain → 415; removed command → 404; invalid JSON → 400;
  - a huge Content-Length gets 401 and the server stays up;
  - 6 idle attacker sockets don't block `/api/health`.
- **macOS runtime check** with 2 real accounts: the main window, inline style bars, tray popup quota bars (48%/100%) and passphrase modal all render under the production CSP. The modal's short-passphrase validation message showed; it was cancelled and nothing was exported.
- **Not verified:**
  - Linux and Windows runtime;
  - Windows shortcut launch at runtime;
  - a reverse proxy (e.g. `tailscale serve`) rewriting Host;
  - running the desktop app and `codex-web` at the same time (the lock only works within one process).

## Failures, risks, and retry safety
- If the installed app offers an update, **decline it** (A16).
- `docs/state/` is untracked in codex-switcher. Commit it or move it out before any `git clean`.
- Known residual limits (in the PR body):
  - a slow static-file reader can hold a handler thread;
  - an abrupt close can lose a 413 response;
  - v1 `.cswf` backups are protected only by a key that is public in the source, so users should re-export.
- Re-running the merge or push is not applicable; it's done.

## Exact resume procedure
1. **Read-only check.** Run from `/Users/jules/codex-review-pipeline-v6-parallel/codex-switcher`:
   ```bash
   git fetch origin
   git log --oneline -1 origin/main
   ```
   Expect `3dfb926` or later.
2. **Next actions (pick one):**
   - **(a) Pipeline fixes A7/A8/A12–A14.** Locally mutating. Start a session in `/Users/jules/codex-review-pipeline-v6-parallel`. Ask first whether to `git init` that folder. The scope is in the audit doc's A7/A8/A12–A14 sections.
   - **(b) A16 updater.** Needs the owner's decision and their own signing key. Repoint the updater or disable it.
   - **(c) `docs/state/`.** Decide whether to commit it or move it out of the codex-switcher repo.

## Completion gate
- **Hardening workstream:** met. Merged, CI green, and runtime-verified on macOS.
- **Whole audit:** not met until A7, A8, A12–A14 and A16 are fixed or explicitly accepted.

## Conversation organization

```text
Conversation organization

Current chat
- Proposed chat name: 2026-10-16–2026-10-19 — codex-switcher security — audit + hardening PR #1 merged
- Recommended conversation project: Decision required: conversation-project inventory not inspectable from Claude Code; candidates "codex-review-pipeline" or "codex-switcher"
- Chat-name status: Pending
- Project-placement status: Recommended only
- Evidence: none (no current-chat title tool in Claude Code)
- User action required: Submit `/rename 2026-10-16–2026-10-19 — codex-switcher security — audit + hardening PR #1 merged`

Successor chat
- Needed: No
```

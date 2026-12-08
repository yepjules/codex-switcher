# SDD ledger — plan: docs/superpowers/plans/2026-10-17-security-hardening.md

Spec: docs/superpowers/specs/2026-10-17-security-hardening-design.md
Base: b31fe47 (plan commit; code base c357686). Baseline: cargo test 61 pass; clippy 34 warnings; tsc clean.

## Pre-flight scan

| Pair / Task | Shared file/interface | Finding |
|---|---|---|
| T1→T2 | write_private_file / ensure_private_dir | consistent signatures |
| T2↔T5 | commands/account.rs import fns | T5 rewrites import commands; must keep T2's mutate_accounts merge pattern |
| T2↔T4? | none | — |
| T3↔T4 | oauth_server.rs (L96 vs L255-330) | disjoint regions, sequential OK |
| T5↔T6 | web.rs (T5 minimal compile fix) | T6 owns full web change; consistent arg names (passphrase, contentsBase64) |
| T6↔T7 | web API args + 401/404 semantics | consistent |
| T7↔T9 | package.json (scripts vs packageManager) | disjoint keys |
| T8 | tauri.conf.json, process.rs | self-consistent |
| T9 | workflows + tests/updaterToolchain.test.ts | must update test in lockstep if it asserts workflow text |
| each task self-consistency | tests vs code steps | consistent after 5 gap rounds |

Ruling: Batch tasks into 4 coder dispatches — A=T1–T4 (Rust storage/http/oauth), B=T5–T6 (backup v2 + web auth), C=T7 (frontend), D=T8–T10 (CSP/Windows, CI, README); T11 run by controller + final review — the user asked for three roles (coder, quality reviewer, auditor) and per-task dispatch would be ~33 agents — cost if wrong: larger review surfaces may let a defect slip; mitigated by auditor + final whole-branch review.
Ruling: Task review = code-quality reviewer + auditor in parallel (both verdicts required) — maps user's three roles onto the skill's task reviewer — cost if wrong: two reviews may disagree; controller adjudicates in loop.
Ruling: T5 coder must preserve T2's mutate_accounts-based import merges — spec §3.4 is binding — cost if wrong: reintroduces A9 race.

## Progress
Batch A (T1–T4): coder DONE_WITH_CONCERNS (partial red-first on T2/T4); commits b31fe47..2c0fedc (df60a01, d1f8822, 31a6597, 2c0fedc); 82 tests pass; clippy 34. Reviews dispatched (quality + auditor).
Batch A review: quality Approved (7 minors, list pending → batch-A-quality-review.md); auditor Approved with L1 (existing installs not tightened until first write) + L2 (delete_account lacks AUTH lock, pre-existing).
Ruling: treat auditor L1 as a fix-loop item despite "Low" — it is a partial miss of SC5 ("including existing installs") — cost if wrong: one extra small commit.
Ruling: fix pre-existing L2 in pass — user CLAUDE.md requires adjacent bugs in touched files be fixed — cost if wrong: slight scope growth.
Batch A fix round 1/5 dispatched (L1, L2).
Task A: minor (deferred): oauth_server.rs:329 error body derived by stripping "OAuth error: " prefix
Task A: minor (deferred): storage.rs:459 mtime-based no-write test weak on coarse fs (use inode/ctime)
Task A: minor (deferred): storage.rs:538 deadlock test mislabels worker panics as deadlock
Task A: minor (deferred): secure_fs.rs:74 dangling symlink now errors (fail-closed) — undocumented
Task A: minor (deferred): secure_fs.rs:83 + account.rs:674 export creates missing parent dirs 0700 — undocumented
Task A: minor (deferred): http.rs:24 singleton test doesn't assert timeouts (reqwest can't expose)
Task A: minor (deferred): storage.rs:414 seeded() return value unused
Batch A: fix round 1/5 (2 addressed, 0 open; commits 2c0fedc..257045f)
Task 1: complete (commits b31fe47..257045f, review clean)
Task 2: complete (commits b31fe47..257045f, review clean)
Task 3: complete (commits b31fe47..257045f, review clean)
Task 4: complete (commits b31fe47..257045f, review clean)
Batch B (T5–T6): BASE 257045f, coder dispatched.
Batch B: coder DONE; commits 97fc458, 0a1ece9; 104 tests; clippy 34; smoke 401/200/415/404/400 + headers. Reviews dispatched.
Ruling: start Batch C coder (frontend only: src/, tests/, package.json) while Batch B reviews run; any Batch B fixer waits until the C coder finishes — files are disjoint and only one coder writes at a time — cost if wrong: a B fix touching the web API contract could force C rework.
Batch C (T7): BASE 0a1ece9, coder dispatched.
Batch C: coder DONE; commit 868133e; web-token 5/5; suite 28 pass 1 skip (pre-existing); tsc+build clean. Reviews dispatched.
Ruling: start Batch D coder (T8–T10) while B/C reviews run; B/C fixers queue behind it — still one writer at a time — cost if wrong: minor rebase-free rework.
Batch D (T8–T10): BASE 868133e, coder dispatched.
Batch C review: quality Approved (6 minors); auditor Approved (2 Low).
Ruling: put into a C fix round (queued behind D coder): storage key → "codexSwitcherWebToken" (spec §3.1 exact), strip hash whenever it contains token= even if empty, in-memory token fallback when sessionStorage throws (+test) — spec-exact name and same-lines robustness — cost if wrong: trivial churn.
Task 7: minor (deferred): platform.ts:52 import-time capture/strip untested
Task 7: minor (deferred): webToken tests miss no-token/no-header, non-401 error passthrough, export/import arg shapes
Task 7: minor (deferred): BackupPassphraseModal helper text lacks aria-describedby
Task 7: minor (deferred): modal no Escape/backdrop close/focus restore (matches existing modals)
Task 7: minor (deferred): wrong import passphrase requires reopening menu
Task 7: minor (deferred): slim import has no web guard (out of scope per brief; backend still supports it)
Batch B audit: Needs fixes — F1 High: tiny_http 0.12.0 EqualReader::drop allocates vec![0; Content-Length] → unauthenticated huge Content-Length crashes codex-web (reproduced by auditor; controller verified equal_reader.rs:70). F2 Low: respond_text (405/static 404) lacks nosniff/CSP. F3 info.
Ruling: fix F1 in this branch by vendoring tiny_http 0.12.0 under src-tauri/vendor/tiny_http-0.12.0 with a patched EqualReader::drop (fixed 8 KiB buffer, stop after MAX drain budget) via [patch.crates-io], mirroring the existing tray-icon vendor precedent — spec SC8 ("every request gets a response", body capped) is binding and catch_unwind can't stop alloc aborts — cost if wrong: vendored crate to maintain; also protects the OAuth localhost server.
Ruling: fix F2 in pass (add static_security_headers to respond_text) — cheap, same file — cost if wrong: none.
Batch B quality: Approved; I-1 = same tiny_http crash (independently reproduced, incl. GET /api/health).
Ruling: include quality M-1 (deadlock test can hang on current_thread runtime → use watchdog that can fail), M-2 (static_security_headers must not silently drop a header → expect/infallible), M-7 (PBKDF2 via spawn_blocking in async commands), M-8 (exact 32-char/8-distinct boundary tests) in Batch B fix round — security-relevant robustness in touched code, user CLAUDE.md says fix adjacent issues in pass — cost if wrong: small extra churn.
Task 6: minor (deferred): CommandFailure dual 400 mapping readability
Task 6: minor (deferred): application/json prefix match accepts application/jsonp (token gates first)
Task 6: minor (deferred): 401 lacks WWW-Authenticate: Bearer
Task 6: minor (deferred): IPv6 "::" bind prints broken URL (pre-existing)
Task 5: minor (deferred): header-tamper test also changes key (binding test covers); redundant test imports
Task 6: minor (deferred): no socket-level test of handle_request gate wiring (smoke covered)
Batch D: coder DONE; commits 83a95b6 (T8), 05aa7c9 (T9), 266c8d9 (T10); pnpm 10.34.7 frozen-lockfile clean; Windows not compiled locally (no rustup). Reviews dispatched (quality + auditor).
Batch D quality: PASS/PASS (pnpm 10.34.7 contains allowBuilds handling, verified in dist).
Task 8: minor (deferred): CSP only build-verified — manual runtime check goes in PR note
Task 9: minor (deferred): 3 non-release workflows lack persist-credentials: false
Task 9: minor (deferred): updater-tests.yml uses npm while repo pins pnpm
Batch D audit: Needs fixes — F1 Medium: tray.html inline <style> → Tauri adds style-src nonce/hash for that page → 'unsafe-inline' ignored → React style={{width}} quota bars in TrayMenu blocked. Controller verified dist/tray.html has 1 <style>, index.html 0. Lows: explorer spawn-success semantics (documented), tag regex allows "..", other workflows lack persist-credentials:false.
Ruling: fix D-F1 by moving tray.html's inline <style> into a CSS file imported from src/tray-main.tsx (Vite emits external CSS) so Tauri adds no style nonce and 'unsafe-inline' stays effective for style attributes; no dangerousDisableAssetCspModification — least-privilege, no CSP weakening — cost if wrong: tray styling regression if Tauri still nonces; mitigated by dist grep (no <style> in dist/*.html) + PR runtime-check note.
Ruling: also tighten tag regex to forbid ".." / leading "." in suffix and add persist-credentials:false to the other 3 workflows — cheap hardening in touched files — cost if wrong: none.
Task 8: minor (deferred): explorer spawn success ≠ valid .lnk (documented trade-off)
Batch B: fix round 1/5 dispatched to original coder (F1 vendor tiny_http, F2, M-1, M-2, M-7, M-8). C fix round queued behind it.
Batch B fix: d488f54; 107 tests (--locked too); clippy 34; smoke huge CL → 401 then health 200. Concerns: vendored crate keeps upstream .github/.gitignore/.gitattributes (cleanup → D fixer); crate-level allow(warnings) in vendored lib.rs; bodies >16 MiB not drained. Scoped re-review dispatched.
Batch C: fix round 1/5 dispatched (C1 key name, C2 strip empty token hash, C3 in-memory fallback).
Batch C fix: 4fdee57; web-token 8/8; suite 31 pass 1 skip; tsc+build clean. Re-review dispatched.
Batch C: fix round 1/5 (3 addressed, 0 open; commits d488f54..4fdee57)
Task 7: complete (commits 0a1ece9..4fdee57, review clean)
Batch D: fix round 1/5 dispatched (D1 tray CSS extraction, D2 regex, D3 persist-credentials, D4 vendor clutter cleanup).
Batch D: fix round 1/5 (4 addressed, 0 open; commits 4fdee57..2fe876e)
Task 8: complete (commits 868133e..2fe876e, review clean)
Task 9: complete (commits 868133e..2fe876e, review clean)
Task 10: complete (commits 868133e..2fe876e, review clean)
Batch B re-review: F1, F2, M-1, M-2, M-7, M-8 ADDRESSED (cargo test --locked 107 pass). New breakage NB1 Important: unauthenticated client declaring Content-Length 1025..16MiB and sending nothing stalls the single handler thread in EqualReader::drop (reproduced: health on new connection times out until first socket closes); also after budget-exceed the connection is reused and leftover body bytes parse as next request (no auth bypass, each re-authorized). NB2 Minor: regression test doesn't cover same-connection reuse / in-budget declared length.
Batch B: fix round 1/5 (6 addressed, 1 new open — NB1 stall; commits 266c8d9..d488f54)
Ruling: carry NB1 (+NB2 test) into the single final fix wave instead of a separate B round 2 — final gap analysis is already running on HEAD and the fix wave must be one dispatch — cost if wrong: none (still fixed before PR).
Final gap analysis dispatched (opus) on c357686..2fe876e.
Final gap analysis: 125 implemented / 4 partial / 0 missing / 3 diverge. Verdict Fix then merge. I-1 Important (= NB1 stall, reproduced). Minors m-1..m-7.
Task 5: complete (commits 257045f..d488f54, NB1 carried to final fix wave)
Task 6: complete (commits 257045f..d488f54, NB1 carried to final fix wave)
Ruling: final fix wave scope = I-1 (socket read/write timeouts in vendored accept loop + small handler pool sharing Arc<Server> + socket regression tests incl. idle-body stall, 401, 415, in-budget same-connection), m-4 (close connection when body not fully drained — no reuse/desync), m-1 (token charset [A-Za-z0-9._~-] + IPv6 URL brackets), m-2 (bad static path → 404 with security headers, not bare 500), m-3 (exact version pin comments), NB2 (covered by tests) — all are security/robustness in touched code — cost if wrong: modest extra vendored-crate diff.
Ruling: m-5 (tailscale serve Host rewrite) not testable here → PR note + README hint, no code — cost if wrong: Tailscale-serve users get 403 until follow-up.
Ruling: m-6 (mutate_accounts save-only-on-change divergence) and pin-comment divergence documented in PR body — cost if wrong: none.
Final fix wave dispatched (fresh fixer, opus).
Final fix wave: 6d54026, f3aa7b1. Scoped re-review: all findings addressed (I-1, m-1..m-4, README); no new Critical/Important. Residual minors: no chunked-close test; drain thread spawned for small fully-read bodies; Windows idle keep-alive gets 408.
Controller gates on f3aa7b1: cargo test --locked 115/0; clippy 34; tsc OK; build OK; node 31 pass/1 skip.
Ruling: open PR against yepjules/codex-switcher main only (never upstream Lampese) with --repo explicit — user CLAUDE.md forbids upstream pushes — cost if wrong: none.
Task 11 (controller): cargo test --locked 107 pass/0 fail; clippy 34; tsc OK; build OK; node tests 31 pass/1 skip(pre-existing); dist <style> 0/0; Client::new none; unpinned uses none; run-block ${{ }} none; save_accounts only in storage.rs (def, mutate_accounts, test seeder); fs::write only in tests; diff secret scan none.

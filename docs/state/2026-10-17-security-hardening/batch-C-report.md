# Batch C (Task 7) report

Status: DONE. Commit: "feat: web token auth and backup passphrase UI" (see `git log -1`).

## Built
- platform.ts: `WEB_TOKEN_STORAGE_KEY`, `extractTokenFromHash`, `webAuthErrorMessage`, `isValidNewPassphrase` (pure, no Tauri load-time imports, so no webToken.ts split needed). Module init captures `#token=` into sessionStorage and strips the hash via replaceState (window-guarded, non-Tauri only). Web `invokeBackend` adds `Authorization: Bearer`, prefers the 401 copy. Export/import take passphrase (Tauri: path+passphrase; web: passphrase / contentsBase64+passphrase||null).
- BackupPassphraseModal (export: two new-password inputs, gated submit, inline errors; import: one current-password input, hint). State cleared when isOpen false. No logging of values.
- App.tsx: full export/import menu items open the modal; handlers take passphrase; failure toasts carry backend message; `handleExportSlimText` web guard toast (error style) before any backend call.

## TDD
RED: `pnpm test:web-token` failed (missing exports, 1 failed file) before implementation. GREEN: 5/5 pass after.

## Gates
- `pnpm test:web-token`: 5 pass, 0 fail
- `node --experimental-strip-types --test tests/*.test.*`: 29 tests, 28 pass, 0 fail, 1 skipped (pre-existing skip)
- `pnpm exec tsc --noEmit`: exit 0
- `pnpm build`: built OK

## Files
package.json, src/lib/platform.ts, src/components/BackupPassphraseModal.tsx (new), src/components/index.ts, src/App.tsx, tests/webToken.test.ts (new)

## Self-review / concerns
- Slim-export menu item still visible in web mode; it shows the guard toast on click (per brief). Note the slim-import button remains; backend removal of web slim commands is not in this task's scope.
- Import in web mode requires entering the modal before the file picker (passphrase asked first), per brief.
- Whole-word dependence on backend error strings for toasts; not verified end-to-end (no backend run).

## Fix round 1
- C1: storage key renamed to `codexSwitcherWebToken` (platform.ts); test asserts the literal value.
- C2: new exported `captureWebTokenFromLocation(loc, history, storage)` called at module init; strips the hash via replaceState whenever it contains `token=` (even empty/malformed).
- C3: module-level `memoryWebToken` set on capture; `readStoredWebToken` prefers sessionStorage, falls back to memory. Test: throwing sessionStorage stub, after capture `invokeBackend` sends `Authorization: Bearer memtok`.
- Tests added to tests/webToken.test.ts (3 new). Note: tests were written together with the implementation in one pass; RED was not separately captured this round.
- Commands: `pnpm test:web-token` 8 pass/0 fail; all tests/*.test.* 32 tests, 31 pass, 0 fail, 1 skipped (pre-existing); `pnpm exec tsc --noEmit` exit 0; `pnpm build` OK.
- Files: src/lib/platform.ts, tests/webToken.test.ts.

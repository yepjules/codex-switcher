# Batch C (Task 7) review, 0a1ece9..868133e

## Part 1: Spec compliance: PASS (with warnings)
Verified against the diff:
- Exports `extractTokenFromHash`, `webAuthErrorMessage`, `isValidNewPassphrase` (scalar count, `[...p].length`), `exportFullBackupFile(passphrase)`, `importFullBackupFile(passphrase?)`, modal with the specified props. Pure helpers live in platform.ts with no load-time Tauri imports, so the webToken.ts split was not needed.
- Contract: web POST sends `Authorization: Bearer` and `application/json`; the 401 copy is exact (em dash matches); Tauri args `{path, passphrase}` / `{path, passphrase: x||null}`; web args `{passphrase}` / `{contentsBase64, passphrase: x||null}`. All match.
- Hash capture is guarded by window and non-Tauri, uses sessionStorage in try/catch, and strips the hash with replaceState.
- Failure toasts carry the backend message (`err instanceof Error ? err.message : String(err)`); Tauri string rejections handled via `String(err)`. `console.error` kept.
- Slim-export web guard is before any backend call, error style.
- Modal copy, inline errors, `autocomplete` values match the brief. State cleared when `isOpen` is false.
- Missing: nothing required. Extra: none.
- Warning: Slim Import menu item/handler is not web-guarded (out of Task 7 scope per brief; web UX slightly inconsistent).

## Part 2: Code quality: APPROVED (no Critical, no Important)

### Minor
1. src/lib/platform.ts:28-32,34-46: if `sessionStorage.setItem` throws (blocked storage), the token is stripped from the URL and never stored, and reads come only from sessionStorage, so even the first load is unauthenticated. Add a module-level in-memory fallback.
2. src/lib/platform.ts:52: the import-time `captureWebTokenFromUrl()` side effect (store + history strip) is untested; tests cover only the pure parser.
3. tests/webToken.test.ts:35-57: only the 401 path is covered. Missing: no Authorization header when no token stored; non-401 error still surfaces `payload.error` (the "backend errors reach the toast" requirement); export/import argument shapes (the cross-task passphrase/contentsBase64 contract is not pinned by any test).
4. src/components/BackupPassphraseModal.tsx:79-81,116-120: helper/hint text not linked via `aria-describedby`. Existing modals don't either.
5. src/components/BackupPassphraseModal.tsx:46-47: `<form role="dialog">` differs from SettingsModal's div structure; no Escape/backdrop close, which matches existing modals (none handle Escape); focus not restored on close (same as existing).
6. src/App.tsx:2171-2180: modal closes immediately on submit, so a wrong import passphrase requires reopening the menu and retyping (UX only; backend error reaches the toast as specified). `mode={backupPassphraseMode ?? "export"}` placeholder is harmless.
7. Web import asks for the passphrase before the file picker; the picker is still triggered synchronously within the submit event (pickBrowserFile has no await before click), so user activation holds.

### Checked and clean
- No passphrase/token logging in the diff; `console.error` logs only the error object.
- State clearing: `useEffect` on `isOpen` resets both fields; component returns null when closed; modal closes before the handler runs.
- Idiom: same Tailwind classes, `role="dialog" aria-modal aria-labelledby`, `role="alert"` errors as SettingsModal; labels via htmlFor/id; `autoFocus` on first input.
- Test isolation: fetch and sessionStorage stubs restored in `finally`.

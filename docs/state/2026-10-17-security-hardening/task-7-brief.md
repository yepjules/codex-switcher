### Task 7: Frontend — web token, passphrase modal, web slim-export guard (§3.1 frontend, §3.2 UI)

**Files:**
- Modify: `src/lib/platform.ts`
- Create: `src/components/BackupPassphraseModal.tsx`
- Modify: `src/components/index.ts` (export the modal)
- Modify: `src/App.tsx` (`handleExportFullFile` ~:1187, `handleImportFullFile` ~:1201, `handleExportSlimText` ~:1132)
- Create: `tests/webToken.test.ts`
- Modify: `package.json` (add `"test:web-token": "node --experimental-strip-types --test tests/webToken.test.ts"`)

**Interfaces:**
- Consumes: Task 5/6 backend argument names: `passphrase` (export, required), `passphrase` (import, optional), and web `contentsBase64`.
- Produces:
  - `export function extractTokenFromHash(hash: string): string | null`
  - `export function webAuthErrorMessage(status: number): string | null`. Returns the exact §3.1 401 copy for 401, else null.
  - `export function isValidNewPassphrase(p: string): boolean`, which is `[...p].length >= 12`. The modal uses it for the submit gate.
  - `exportFullBackupFile(passphrase: string): Promise<boolean>`
  - `importFullBackupFile(passphrase?: string): Promise<ImportAccountsSummary | null>`
  - `<BackupPassphraseModal mode="export" | "import" isOpen onSubmit={(p: string) => void} onClose />`

- [ ] **Step 1: Write failing tests** in `tests/webToken.test.ts` (node:test + assert, importing from `../src/lib/platform.ts` the way existing tests import their libs):
  - `extractTokenFromHash("#token=abc")` → `"abc"`
  - `("#foo=1&token=abc")` → `"abc"`
  - `("")` and `("#foo=1")` → null
  - `("#token=a%2Bb")` → `"a+b"`
  - `("#token=")` → null
  - `webAuthErrorMessage(401)` equals `"Web access token missing or invalid — reopen the URL printed by codex-web"`; `webAuthErrorMessage(400)` → null.
  - `invokeBackend` (web branch). Stub `globalThis.fetch` to record its init and return `new Response("", {status: 401})`, and stub `globalThis.sessionStorage` with a Map-backed object containing the token `"tok"`. Then assert that `invokeBackend("list_accounts")` rejects with the exact 401 message, and that the recorded `headers.Authorization === "Bearer tok"`. Ensure `isTauriRuntime()` is false (no `window.__TAURI_INTERNALS__`); if `window` is undefined in node, the web branch must still work with `globalThis`.
  - `isValidNewPassphrase` (pure helper exported from the same module): `"abcdefghijkl"` → true; `"😀😀😀😀😀😀"` (6 scalars, `.length` 12) → false; `"ééééééééééé1"` → true.

  If importing `platform.ts` pulls Tauri modules at load time, move the two pure helpers into a new `src/lib/webToken.ts`, re-export them from `platform.ts`, and import the new file in the test.
- [ ] **Step 2: Run it and confirm it fails.** `pnpm test:web-token` → FAIL.
- [ ] **Step 3: Implement.**
  - Module init (outside Tauri, guarded by `typeof window !== "undefined"`): run `extractTokenFromHash(location.hash)`; if non-null, set `sessionStorage` (in try/catch), then `history.replaceState(null, "", location.pathname + location.search)`.
  - `invokeBackend` (web branch): add `Authorization: Bearer ${token}` when a token is stored. On `!response.ok`, prefer `webAuthErrorMessage(status)` over `payload.error`.
  - `exportFullBackupFile(passphrase)`: Tauri invokes `{ path, passphrase }`; web invokes `{ passphrase }`.
  - `importFullBackupFile(passphrase?)`: Tauri `{ path, passphrase: passphrase || null }`; web `{ contentsBase64, passphrase: passphrase || null }`.
  - Modal: follow `SettingsModal.tsx` structure and styling classes. Export mode has two password inputs (`autocomplete="new-password"`), a submit button disabled until `isValidNewPassphrase(p)` and the two match, and inline helper text "At least 12 characters. You will need this passphrase to restore the backup." Import mode has one input (`autocomplete="current-password"`) with the hint "Leave blank for backups made before this version". Clear state when `isOpen` turns false. Never `console.log` the value.
  - `App.tsx`: the full export/import buttons open the modal; its `onSubmit` calls the existing handlers with the passphrase.
    - In `handleExportFullFile` and `handleImportFullFile`, the failure toast must carry the backend message: `` `Full export failed: ${err instanceof Error ? err.message : String(err)}` ``, and likewise for import. That way §4's "This backup is passphrase-protected", "Passphrase must be at least 12 characters" and the wrong-passphrase error reach the user.
    - Keep `console.error` of the error object; it never contains the passphrase.
  - The modal in export mode shows the inline error "Passphrase must be at least 12 characters" when the input is non-empty and `!isValidNewPassphrase`, and "Passphrases do not match" when the confirm field differs. In `handleExportSlimText`, if `!isTauriRuntime()`, show the toast "Slim export is unavailable in web mode; use the encrypted full backup" (error style) and return before calling the backend.
- [ ] **Step 4: Run all gates.** `pnpm test:web-token` PASS; all other `tests/*.test.ts` PASS; `pnpm exec tsc --noEmit` clean; `pnpm build` succeeds.
- [ ] **Step 5: Commit.** `git commit -m "feat: web token auth and backup passphrase UI"`


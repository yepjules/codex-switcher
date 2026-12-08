### Task 8: Tauri CSP (§3.7) and Windows shortcut launch (§3.9)

**Files:**
- Modify: `src-tauri/tauri.conf.json` (`app.security`)
- Modify: `src-tauri/src/commands/process.rs:~1326-1332`

These are bundled because each is a few lines of config/platform code with build-only verification.

- [ ] **Step 1: Set the CSP.** Set `app.security.csp` to the exact §3.7 string, `"devCsp": null` and `"freezePrototype": true`. Keep any other existing keys.
- [ ] **Step 2: Verify the bundle.**
  - `pnpm build`, then `grep -c '<script' dist/index.html dist/tray.html`: every match must have `type="module"` with `src=`; there must be no inline script bodies (`grep -n '<script>' dist/*.html` → empty).
  - `cd src-tauri && cargo build` succeeds; Tauri validates the conf schema at build time.
- [ ] **Step 3: Fix the Windows launcher.** Replace the body of `open_windows_shortcut` per §3.9:
  - `let explorer = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows")).join("explorer.exe");` (fully qualified: `process.rs` doesn't import `PathBuf`)
  - `Command::new(explorer).arg(path).creation_flags(CREATE_NO_WINDOW).spawn().is_ok()`
  - Add a comment explaining why the exit code is ignored.

  Check it compiles for Windows if the target is installed (`rustup target list --installed | grep windows`): `cargo check --target x86_64-pc-windows-msvc` may fail on non-Rust deps, so `cargo check --target x86_64-pc-windows-gnu --lib` is best effort. If neither works, note "Windows not compiled locally" in the report; CI covers it.
- [ ] **Step 4: Commit.** `git commit -m "fix: enable strict webview CSP and launch Windows shortcuts without cmd.exe"`


### Task 10: README (§3.10)

**Files:**
- Modify: `README.md`: the LAN/web section (around the lines mentioning `pnpm lan`/LAN/Tailscale), plus a **new `## Backups` section** right after it. No backup section exists today; the feature bullet at line ~20 may get a one-phrase "passphrase-protected" tweak.

- [ ] **Step 1: Update the docs.** Write the §3.10 content: the token URL, a "keep it secret" warning, the browser history caveat, `CODEX_SWITCHER_WEB_TOKEN` (≥32 chars), cleartext HTTP with a recommendation for `tailscale serve` or `ssh -L`, slim export unavailable in web mode, the backup passphrase requirement (≥12), that old `.cswf` files still import (leave the passphrase blank) but are protected only by a key that is public in the source, and the advice to re-export old backups with a passphrase and delete the old files. Don't include any real token or the legacy constant.
- [ ] **Step 2: Commit.** `git commit -m "docs: document LAN token auth and backup passphrases"`


### Task 9: CI/release hardening (§3.8)

**Files:**
- Modify: `.github/workflows/build.yml`, `.github/workflows/pull-request-validation.yml`, `.github/workflows/linux-startup-tests.yml`, `.github/workflows/updater-tests.yml`
- Create: `.github/dependabot.yml`
- Modify: `package.json` (`packageManager`)
- Check: `tests/updaterToolchain.test.ts`. If it asserts workflow contents such as `version: 9` or action tags, update it in lockstep.

- [ ] **Step 1: Resolve SHAs.** For each action in use, run `gh api repos/{owner}/{repo}/commits/{ref} -q .sha`:
  - `actions/checkout` `v4` and `v5`
  - `actions/setup-node` `v4` and `v7` (if `v7` doesn't resolve, use the latest existing major and note it)
  - `pnpm/action-setup` `v4`
  - `dtolnay/rust-toolchain` `stable`
  - `tauri-apps/tauri-action` `v0`

  Then replace every `uses: X@ref` with `uses: X@<sha> # <ref>`.
- [ ] **Step 2: Edit `build.yml`.**
  - Add top-level `permissions: {}` and job-level `permissions: contents: write` on the release job.
  - Checkout: `persist-credentials: false`, plus a comment on the release-note step about private forks.
  - "Determine tag": move `inputs.version`, `github.ref_name` and `github.event_name` into `env:` (`INPUT_VERSION`, `REF_NAME`, `EVENT_NAME`), pick the tag in bash, validate it with `[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || { echo "::error::invalid version tag"; exit 1; }`, then write it to `$GITHUB_OUTPUT`.
  - "Determine release note": add `EVENT_NAME: ${{ github.event_name }}` to **this step's own** `env:` (step env doesn't carry over from "Determine tag"), use `"$EVENT_NAME"` in the script, and use the delimiter `delim="EOF_$(openssl rand -hex 16)"`.
  - Install: `pnpm install --frozen-lockfile`.
  - Remove `version: 9` from `pnpm/action-setup` in every workflow.
  - In other workflows, add top-level `permissions: contents: read` where it's absent.
- [ ] **Step 3: Set `packageManager`.**
  - Find the earliest pnpm version that honors `allowBuilds` (check pnpm's changelog or docs via `npm view pnpm versions` plus the release notes). Choose the newest stable in that line.
  - Run `corepack pnpm@<ver> install --frozen-lockfile`, or `npx pnpm@<ver> install --frozen-lockfile`. It must succeed with `git diff --exit-code pnpm-lock.yaml`.
  - If no version both honors `allowBuilds` and keeps the lockfile unchanged, apply the §6 risk-2 fallback instead: add `"pnpm": { "onlyBuiltDependencies": ["esbuild"] }` to `package.json`, keep `pnpm/action-setup` without `version` but set `packageManager` to a 9.x/10.x version that passes `--frozen-lockfile`. Document which branch was taken in the commit body.
- [ ] **Step 4: Add `.github/dependabot.yml`:** version 2, `package-ecosystem: "github-actions"`, `directory: "/"`, `schedule.interval: "weekly"`.
- [ ] **Step 5: Verify.**
  - `python3 -c 'import yaml,sys;[yaml.safe_load(open(f)) for f in sys.argv[1:]]' .github/workflows/*.yml .github/dependabot.yml` exits 0.
  - `grep -nE 'uses: [^ ]+@(v[0-9]+|stable|main)\b' .github/workflows/*.yml` → empty.
  - `grep -n '\${{' .github/workflows/build.yml` → every hit is inside `env:`, `with:`, `if:` or `matrix`, never on a `run:` line or inside a `run: |` block. Check this with `awk` over run blocks, or by inspection, and include the evidence in the report.
  - `pnpm test:updater` PASS.
- [ ] **Step 6: Commit.** `git commit -m "ci: pin actions, block workflow script injection, enforce pnpm build policy"`


# Upstream Sync Playbook (`cloudspannerecosystem/spannercg` -> `Topping/spannercg`)

This runbook instructs AI agents (and `.github/workflows/upstream-sync.yml`) how to merge upstream commits safely and resolve any compile-time or runtime drift.

---

## 1. Branch & Remote Rules

- `upstream` points to `https://github.com/cloudspannerecosystem/spannercg.git` with push URL set to `DISABLED`.
- **Always merge (`git merge --no-ff upstream/main`), never rebase `main`.**
- Never enable `.github/workflows/nightly-omni.yml` on `Topping/spannercg` (`gh workflow disable nightly-omni.yml --repo Topping/spannercg`). Do **not** edit or delete `.github/workflows/nightly-omni.yml` in git (`__tests__/architecture-guards.test.ts` checks its contents!).

---

## 2. Standard AI Upstream Sync Procedure

```bash
# 1. Ensure Node 24 + clean working tree
. "$HOME/.nvm/nvm.sh"
git status --porcelain   # must be empty

# 2. Fetch upstream and create an isolated sync branch
git fetch upstream main
UPSTREAM_SHA=$(git rev-parse --short upstream/main)
git checkout -B "sync/upstream-${UPSTREAM_SHA}" main

# 3. Merge upstream/main without fast-forward
git merge --no-ff --no-edit upstream/main
```

### Case A: `git merge` Succeeds Cleanly
Run the full mechanical verification suite immediately:
```bash
npm ci
npm run verify:fork
```
If `npm run verify:fork` exits `0`, check whether upstream added any new `__tests__/*-omni.test.ts` files (`git diff --name-status main...upstream/main -- '__tests__/*-omni.test.ts'`).
- If **new `*-omni.test.ts` files were added**, port corresponding `*-pg.test.ts` suites (Section 4) before merging to `main`.
- Otherwise, the sync branch is ready to merge/PR into `main`.

---

### Case B: Merge Conflict Occurred
Because `REQ-ISO-01` limits upstream edits to `11` allowlisted files (`<= 120` added LOC), conflicts can **only** occur in those allowlisted choke points. Resolve them deterministically:

1. **`package.json` / `package-lock.json`:**
   - Accept upstream's `version`, `dependencies`, `devDependencies`, and `scripts` changes completely.
   - Re-apply our additive entries: `"pg"` in `dependencies`, `"@types/pg"` in `devDependencies`, SQL asset copy in `copy-assets` (if Phase 1+ is active), and `"check:diff"`, `"test:pg"`, `"verify:fork"` in `scripts`.
   - Regenerate `package-lock.json` cleanly via `npm install --package-lock-only` followed by `npm ci` (verify `__tests__/architecture-guards.test.ts` passes!).
2. **`src/db/spanner-store.ts` / `src/registry/registry-store.ts` / `src/registry/job-ledger.ts` / `src/db/spanner-preflight.ts` / `src/bin/codegraph.ts`:**
   - Take upstream's version of the surrounding method first, then re-insert the 4–15 line `if (opts.backend === 'postgres')` delegation guard at the top of the factory/method.
3. **`src/db/connection-profile.ts` / `src/setup/global-config.ts`:**
   - Preserve all upstream validation rules for `'cloud'` and `'omni'` verbatim; keep `'postgres'` as the third discriminated-union branch using `postgresUrl`.

---

### Case C: `npm run build` Fails in `src/backends/postgres/type-conformance.ts`
**This is a feature, not a bug:** it means upstream added or modified a public method on `SpannerStore` or `RegistryStore`!
1. Read `git diff main...upstream/main -- src/db/driver.ts src/db/queries.ts src/db/spanner-store.ts src/registry/registry-store.ts`.
2. Inspect both the SQLite reference implementation (`src/db/queries.ts`) and Spanner implementation (`src/db/spanner-store.ts` / `src/registry/registry-store.ts`) to understand exact semantics, tie-breaking sort order, and null handling.
3. Implement the matching PostgreSQL method in `src/backends/postgres/postgres-graph-store.ts` or `postgres-registry-store.ts` following `src/backends/postgres/AGENTS.md`.
4. Add unit + real-PostgreSQL parity test coverage (`>= 90%` lines/functions, `>= 85%` branches) and re-run `npm run verify:fork`.

---

## 3. Porting Newly Added Upstream `*-omni.test.ts` Suites

Whenever upstream adds `__tests__/<name>-omni.test.ts`:
1. Classify whether it tests **Omni-only transport mechanics** (e.g., gRPC frame cap / Spanner `MutationGroup` 80k limit / `:15000` Docker banner) vs. **remote backend behavior** (graph push/hydrate, MCP tools, cross-repo SCIP, `JobLedger`, source storage, drop-repo).
2. For every remote backend behavioral suite, create `__tests__/<name>-pg.test.ts` using `__tests__/helpers/pg-test-env.ts`, increment `EXPECTED_MIN_PG_SUITES` in `scripts/ci/pg-gate.cjs`, and record the mapping in `docs/postgres/IMPLEMENTATION_TRACKER.md`.

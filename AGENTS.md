# AI Contributor Rules — SpannerCG PostgreSQL Fork (`Topping/spannercg`)

This repository is an **AI-built and AI-maintained private fork** of [`cloudspannerecosystem/spannercg`](https://github.com/cloudspannerecosystem/spannercg) adding a first-class **PostgreSQL 18–19+ (vanilla & AWS RDS)** remote backend (`backend: 'postgres'`) while keeping upstream divergence near zero.

> **Scope note:** These instructions govern AI agents modifying **this repository**. Never put fork-development instructions in `plugin/rules/AGENTS.md` or `plugin/SPANNERCG.md` (those ship to end-users and are strictly length-checked by `__tests__/plugin-manifests.test.ts`).

---

## 1. Golden Rules (Non-Negotiable Invariants)

1. **Private Fork — Never Rename the Package or Binary:**
   Keep `"name": "@google-cloud/spannercg"` in `package.json`, CLI binary `spannercg`, repo config `spannercg.json`, `~/.config/spannercg/config.json`, and all `plugin/*` manifests untouched. Renaming `"name"` breaks `__tests__/plugin-manifests.test.ts` and creates 13-file merge conflicts on every upstream version bump.
2. **Strict Upstream Touchpoint Allowlist (`11` allowlisted files, `<= 120` added LOC):**
   Enforced mechanically by `node scripts/ci/check-upstream-diff.mjs`. Almost all fork code MUST live in new, fork-owned paths (`src/backends/postgres/`, `src/setup/postgres.ts`, `deploy/`, `docs/postgres/`, `scripts/ci/`, `scripts/dev/`, `__tests__/*-pg.test.ts`).
   The **only** upstream-tracked files you may ever edit are:
   - `.gitignore` (transient Postgres test reports & local DB2 data dirs)
   - `package.json` & `package-lock.json` (`pg`, `@types/pg`, `copy-assets`, `test:pg*` / `verify:fork` scripts)
   - `vitest.config.ts` (adding Postgres files to `coverage.include`)
   - `src/db/connection-profile.ts` (`SpannerBackendKind` union + `postgres` profile using `postgresUrl`, NEVER `.endpoint`)
   - `src/setup/global-config.ts` (switch-safe non-secret `postgres` profile persistence)
   - `src/db/spanner-store.ts` (factory dispatch in `SpannerStore.open` / `SpannerStore.create`)
   - `src/registry/registry-store.ts` (factory dispatch in `RegistryStore.open` / `RegistryStore.create` / `RegistryStore.openOrCreate`)
   - `src/registry/job-ledger.ts` (thin delegation seam to `PostgresJobLedger` — **never** regex-transpile GoogleSQL at runtime)
   - `src/db/spanner-preflight.ts` & `src/bin/codegraph.ts` (`setup`/`connect --backend postgres` & error hints)
3. **Never Edit Upstream Guards, Omni Suites, or Upstream Workflows:**
   `__tests__/architecture-guards.test.ts` asserts exact literals inside `README.md`, `.github/workflows/ci.yml`, `.github/workflows/nightly-omni.yml`, and `scripts/ci/omni-*`. Leave all of those untouched; put fork CI in `.github/workflows/postgres-ci.yml` and `.github/workflows/upstream-sync.yml`, and fork guards in `__tests__/postgres-architecture-guards.test.ts`.
4. **Never Declare Done Without `npm run verify:fork` Passing:**
   Every change must pass `npm run verify:fork` (`build` -> `check-upstream-diff` -> `vitest --coverage` -> real-PostgreSQL `*-pg.test.ts` suites -> `pg-gate.cjs` zero-skip check).
5. **Zero Test Cheating or Guardrail Tampering:**
   Never add `if (!pgUp) return`, `it.skip`, `it.todo`, `describe.only`, mock `pg.Pool` in `*-pg.test.ts` integration tests, install additional npm packages beyond `pg` / `@types/pg`, or edit `scripts/ci/check-upstream-diff.mjs`, `__tests__/postgres-architecture-guards.test.ts`, or `vitest.config.ts` thresholds (`scripts/ci/pg-gate.cjs` `EXPECTED_MIN_PG_SUITES` may only be ratcheted upward).

---

## 2. Environment & Commands

- **Node 24 via `nvm`:** Non-interactive subagent shells may need `. "$HOME/.nvm/nvm.sh"` before `node`/`npm` if `~/.nvm` is not yet on inherited `PATH`. Never invoke Windows `node.exe` under WSL2.
- **Local Sandboxed PostgreSQL:** `__tests__/helpers/pg-test-env.ts` automatically boots an unprivileged ephemeral `pg_ctl` cluster in `$TMPDIR` on a loopback port when `SPANNERCG_POSTGRES_URL` is unset (zero Docker socket needed, safe across parallel `git worktree`s, and compatible with `__tests__/helpers/egress-guard.cjs`).
- **Key Scripts (Zero-Bloat Quiet Output on Pass, Distilled Diffs on Fail):**
  - **NEVER run raw `npx vitest run` or `npm test`** — raw Vitest TTY spinners emit megabytes of ANSI redraw frames that bloat agent context windows. Always use the quiet wrappers below (`scripts/dev/run-quiet.mjs`), which emit 1 line per passing stage and print ONLY failing test assertions/coverage errors on failure:
  - `bash scripts/dev/bootstrap-check.sh` — Check workstation readiness (`node` v24, `pg_ctl`, `upstream` remote).
  - `npm run build` — Compile TypeScript (including `PublicSurface<SpannerStore>` conformance) & copy SQL/WASM assets.
  - `npm run check:diff` — Verify upstream touchpoint allowlist & `<= 120` LOC diff budget against `upstream/main`.
  - `npm run test:quiet -- __tests__/<file>.test.ts` — Fast targeted test execution (1-line `PASS` summary, or exact failing assertion diff + `/tmp` log pointer).
  - `npm run test:pg` — Run real-PostgreSQL integration suites quietly + `pg-gate.cjs` anti-skip verifier.
  - `npm run verify:fork` — Run the full mandatory verification pipeline quietly before committing/merging.

---

## 3. Required Reading Before Modifying Postgres or Syncing Upstream

- **Writing code in `src/backends/postgres/`:** Read [`src/backends/postgres/AGENTS.md`](src/backends/postgres/AGENTS.md) first (covers upstream comment regex traps, `quotePgSchema`, `UNNEST`, `OID 20`, canonical edge `ORDER BY`, and AWS RDS/PgBouncer constraints).
- **Normative invariants & acceptance criteria:** [`docs/postgres/REQUIREMENTS.md`](docs/postgres/REQUIREMENTS.md)
- **Schema-per-repo & query architecture:** [`docs/postgres/ARCHITECTURE.md`](docs/postgres/ARCHITECTURE.md)
- **Merging `upstream/main` & resolving drift:** [`docs/postgres/UPSTREAM_SYNC_PLAYBOOK.md`](docs/postgres/UPSTREAM_SYNC_PLAYBOOK.md)
- **Current phase status & Omni -> PG test parity matrix:** [`docs/postgres/IMPLEMENTATION_TRACKER.md`](docs/postgres/IMPLEMENTATION_TRACKER.md)

---

## 4. Clean-Context Multi-Agent Orchestration Protocol

> **Workspace Precedence:** For this repository, this 3-tier split overrides any global fallback rule routing implementation worktrees to `claude-bridge`.

1. **Tier 1 — Main Gemini Orchestrator = Thin Context Coordinator:**
   - Never read large `src/` files (`> 200` lines), edit implementation/test code, or run full test suites directly in the top-level orchestrator conversation. Track only `docs/postgres/IMPLEMENTATION_TRACKER.md`, `git status`, and `git log --oneline`.
2. **Tier 2 — Gemini Subagents = Code & Test Implementers (`define_subagent` / `invoke_subagent`):**
   - Delegate each vertical feature/test slice to a dedicated Gemini implementer subagent (`EnableWriteTools: true`, `EnableMCPTools: false`) so all file reads, compiler iterations, and test loops stay in disposable subagent contexts.
   - Run sequential slices with `Workspace: "inherit"` (reusing `node_modules/`), or parallel disjoint slices with `Workspace: "share"` (symlinking `node_modules` from the main checkout).
   - Subagents must use `npm run test:quiet -- <file>` and `npm run verify:fork`, commit cleanly on the target branch, and return a `<= 25`-line structured receipt.
3. **Tier 3 — Claude Bridge = Dedicated Read-Only Adversarial Reviewer (`claude-bridge`):**
   - Wrap `claude-bridge` calls inside a thin MCP-waiter subagent (`EnableWriteTools: false`, `EnableMCPTools: true`) calling `claude_start` (`workspace_mode: "inherit"`, `permission_profile: "readonly"`, `effort: "high"`) + `claude_wait`, returning only `VERDICT: PASS | CHANGES_REQUIRED` and numbered findings so MCP polling logs never enter the main orchestrator. Never use `claude-bridge` for `workspace_mode: "worktree"` edits unless Gemini hits a hard quota limit.
   - On `CHANGES_REQUIRED`, route findings to a Gemini implementer subagent to fix + commit, re-verify via `claude_send` on the same `task_id` until `VERDICT: PASS`, and call `claude_cleanup`.
   - Every milestone slice must pass Claude's read-only audit checking:
     - `node scripts/ci/check-upstream-diff.mjs` compliance;
     - Zero session-level state (`SET search_path`, session advisory locks) that breaks AWS RDS Proxy / PgBouncer transaction pooling;
     - Canonical edge sort order (`compareEdgesCanonical`), `OID 20` numeric typing, `pg` `connectionString` clobber avoidance, and idempotent `ON CONFLICT` writes;
     - Secret/password redaction across all error messages, logs, and config persistence.

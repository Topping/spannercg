# AI Contributor Rules — SpannerCG PostgreSQL Fork (`Topping/spannercg`)

This repository is an **AI-built and AI-maintained private fork** of [`cloudspannerecosystem/spannercg`](https://github.com/cloudspannerecosystem/spannercg) adding a first-class **PostgreSQL 18–19+ (vanilla & AWS RDS)** remote backend (`backend: 'postgres'`) while keeping upstream divergence near zero.

> **Scope note:** These instructions govern AI agents modifying **this repository**. Never put fork-development instructions in `plugin/rules/AGENTS.md` or `plugin/SPANNERCG.md` (those ship to end-users and are strictly length-checked by `__tests__/plugin-manifests.test.ts`).

---

## 1. Golden Rules (Non-Negotiable Invariants)

1. **Private Fork — Never Rename the Package or Binary:**
   Keep `"name": "@google-cloud/spannercg"` in `package.json`, CLI binary `spannercg`, repo config `spannercg.json`, `~/.config/spannercg/config.json`, and all `plugin/*` manifests untouched. Renaming `"name"` breaks `__tests__/plugin-manifests.test.ts` and creates 13-file merge conflicts on every upstream version bump.
2. **Strict Upstream Touchpoint Allowlist (`<= 8` files, `<= 120` net changed LOC):**
   Enforced mechanically by `node scripts/ci/check-upstream-diff.mjs`. Almost all fork code MUST live in new, fork-owned paths (`src/backends/postgres/`, `src/setup/postgres.ts`, `deploy/`, `docs/postgres/`, `scripts/ci/`, `scripts/dev/`, `__tests__/*-pg.test.ts`).
   The **only** upstream-tracked files you may ever edit are:
   - `package.json` & `package-lock.json` (`pg`, `@types/pg`, `copy-assets`, `test:pg*` / `verify:fork` scripts)
   - `vitest.config.ts` (adding Postgres files to `coverage.include`)
   - `src/db/connection-profile.ts` (`SpannerBackendKind` union + `postgres` profile using `postgresUrl`, NEVER `.endpoint`)
   - `src/setup/global-config.ts` (switch-safe non-secret `postgres` profile persistence)
   - `src/db/spanner-store.ts` (factory dispatch in `SpannerStore.open` / `SpannerStore.create`)
   - `src/registry/registry-store.ts` (factory dispatch in `RegistryStore.open` / `RegistryStore.create`)
   - `src/registry/job-ledger.ts` (thin delegation seam to `PostgresJobLedger` — **never** regex-transpile GoogleSQL at runtime)
   - `src/db/spanner-preflight.ts` & `src/bin/codegraph.ts` (`setup`/`connect --backend postgres` & error hints)
3. **Never Edit Upstream Guards, Omni Suites, or Upstream Workflows:**
   `__tests__/architecture-guards.test.ts` asserts exact literals inside `README.md`, `.github/workflows/ci.yml`, `.github/workflows/nightly-omni.yml`, and `scripts/ci/omni-*`. Leave all of those untouched; put fork CI in `.github/workflows/postgres-ci.yml` and `.github/workflows/upstream-sync.yml`, and fork guards in `__tests__/postgres-architecture-guards.test.ts`.
4. **Never Declare Done Without `npm run verify:fork` Passing:**
   Every change must pass `npm run verify:fork` (`build` -> `check-upstream-diff` -> `vitest --coverage` -> real-PostgreSQL `*-pg.test.ts` suites -> `pg-gate.cjs` zero-skip check).
5. **Zero Test Cheating:**
   Never add `if (!pgUp) return`, `it.skip`, `it.todo`, `describe.only`, mock `pg.Pool` in `*-pg.test.ts` integration tests, or lower coverage/suite thresholds in `vitest.config.ts` or `scripts/ci/pg-gate.cjs`.

---

## 2. Environment & Commands

- **Node 24 via `nvm`:** Non-interactive subagent shells may need `. "$HOME/.nvm/nvm.sh"` before `node`/`npm` if `~/.nvm` is not yet on inherited `PATH`. Never invoke Windows `node.exe` under WSL2.
- **Local Sandboxed PostgreSQL:** `__tests__/helpers/pg-test-env.ts` automatically boots an unprivileged ephemeral `pg_ctl` cluster in `$TMPDIR` on a loopback port when `SPANNERCG_POSTGRES_URL` is unset (zero Docker socket needed, safe across parallel `git worktree`s, and compatible with `__tests__/helpers/egress-guard.cjs`).
- **Key Scripts:**
  - `bash scripts/dev/bootstrap-check.sh` — Check workstation readiness (`node` v24, `pg_ctl`, `upstream` remote).
  - `npm run build` — Compile TypeScript (including `PublicSurface<SpannerStore>` conformance) & copy SQL/WASM assets.
  - `npm run check:diff` — Verify upstream touchpoint allowlist & `<= 120` LOC diff budget against `upstream/main`.
  - `npm test` — Run fast unit tests + architecture guards.
  - `npm run test:pg` — Run real-PostgreSQL integration suites + `pg-gate.cjs` anti-skip verifier.
  - `npm run verify:fork` — Run the full mandatory verification pipeline before committing/merging.

---

## 3. Required Reading Before Modifying Postgres or Syncing Upstream

- **Writing code in `src/backends/postgres/`:** Read [`src/backends/postgres/AGENTS.md`](src/backends/postgres/AGENTS.md) first (covers upstream comment regex traps, `quotePgSchema`, `UNNEST`, `OID 20`, canonical edge `ORDER BY`, and AWS RDS/PgBouncer constraints).
- **Normative invariants & acceptance criteria:** [`docs/postgres/REQUIREMENTS.md`](docs/postgres/REQUIREMENTS.md)
- **Schema-per-repo & query architecture:** [`docs/postgres/ARCHITECTURE.md`](docs/postgres/ARCHITECTURE.md)
- **Merging `upstream/main` & resolving drift:** [`docs/postgres/UPSTREAM_SYNC_PLAYBOOK.md`](docs/postgres/UPSTREAM_SYNC_PLAYBOOK.md)
- **Current phase status & Omni -> PG test parity matrix:** [`docs/postgres/IMPLEMENTATION_TRACKER.md`](docs/postgres/IMPLEMENTATION_TRACKER.md)

---

## 4. Multi-Agent Worktree & Review Protocol

1. **Isolate Edits:** Execute multi-file feature slices in isolated `git worktree` branches (`claude-bridge/<task_id>` or feature branches). Each worktree gets its own `$TMPDIR` `pg_ctl` instance automatically.
2. **Adversarial Cross-Review:** Before merging a feature branch or upstream sync into `main`, run a read-only review checking:
   - `node scripts/ci/check-upstream-diff.mjs` passes;
   - Zero session-level state (`SET search_path`, session advisory locks, unprepared session temp tables) that breaks AWS RDS Proxy / PgBouncer transaction pooling;
   - Canonical edge sort order (`compareEdgesCanonical`) and idempotent `ON CONFLICT` writes;
   - Secret/password redaction across all error messages, logs, and config persistence.

# PostgreSQL Backend Normative Requirements (`REQ-*`)

This specification defines the machine-verifiable invariants for the PostgreSQL backend fork of SpannerCG. Every AI implementation task and adversarial code review must verify compliance against these IDs.

---

## 1. Upstream Isolation & Diff-Budget Requirements (`REQ-ISO`)

| ID | Requirement | Mechanical Verification |
|---|---|---|
| `REQ-ISO-01` | **Touchpoint Allowlist & `<= 120` LOC Budget:** Modifications to upstream-tracked files are strictly restricted to: `.gitignore`, `package.json`, `package-lock.json`, `vitest.config.ts`, `src/db/connection-profile.ts`, `src/setup/global-config.ts`, `src/db/spanner-store.ts`, `src/registry/registry-store.ts`, `src/registry/job-ledger.ts`, `src/db/spanner-preflight.ts`, and `src/bin/codegraph.ts`. Excluding `package-lock.json`, total added/modified lines across allowlisted upstream files must stay `<= 120` LOC. | `scripts/ci/check-upstream-diff.mjs` |
| `REQ-ISO-02` | **Immutable Upstream Tests, Docs & Workflows:** Zero edits to `__tests__/architecture-guards.test.ts`, `__tests__/*-omni.test.ts`, `scripts/ci/omni-*`, `.github/workflows/{ci,nightly-omni,npm-publish,terraform}.yml`, or `plugin/**`. | `scripts/ci/check-upstream-diff.mjs` + `__tests__/architecture-guards.test.ts` |
| `REQ-ISO-03` | **Private Fork Identity Preservation:** Retain `"name": "@google-cloud/spannercg"` in `package.json`, CLI binary `spannercg`, and `spannercg.json` repo config format so upstream merges never conflict on version bumps and all agent plugins/installers work unchanged. | `__tests__/plugin-manifests.test.ts` |
| `REQ-ISO-04` | **Pure-JS Driver Encapsulation:** Only `src/backends/postgres/pg-pool.ts` (and test helper `__tests__/helpers/pg-test-env.ts`) may import `pg`. `pg-native` and any native C/C++ addons are forbidden so `scripts/build-bundle.sh` remains pure cross-platform file packaging. | `__tests__/postgres-architecture-guards.test.ts` |
| `REQ-ISO-05` | **Compile-Time Public-Surface Conformance:** `PostgresGraphStore` and `PostgresRegistryStore` must structurally satisfy the full public method surface of `SpannerStore` and `RegistryStore` (including duck-typed methods like `gqlNeighborhoodIds`, `gqlNeighborhoodIdsMulti`, `gqlImplementerCounts`, `getFileContents`, and `hasSearchShim`). | `src/backends/postgres/type-conformance.ts` (`npm run build`) |

---

## 2. Data-Plane & Semantic Parity Requirements (`REQ-PAR`)

| ID | Requirement | Mechanical Verification |
|---|---|---|
| `REQ-PAR-01` | **Single-Database Schema-per-Repo Tenancy:** Map the shared catalog (`codegraph-registry` or custom `registryDatabase`) and each per-repo `graph_database` (`cg-<slug>`) to PostgreSQL schemas inside a single database, sharing one process-wide `pg.Pool` across all `RepoRouter` handles (`HANDLE_CEILING = 64`). | `__tests__/multi-repo-explore-pg.test.ts` |
| `REQ-PAR-02` | **Vanilla PostgreSQL 18–19+ Target:** Target modern PostgreSQL **18** (current AWS RDS latest production GA & Ubuntu 26.04 native package) and **19** (newest upstream major) with zero third-party extensions (`pgvector`, Apache AGE, `pg_cron` forbidden). Built-in `pg_trgm` is optional and used solely when `SPANNERCG_NO_SEARCH_SHIM=1`. | `.github/workflows/postgres-ci.yml` (PG 18 & PG 19 matrix) |
| `REQ-PAR-03` | **Natural-Key Graph & Hydration Equivalence:** After indexing/syncing a multi-language + SCIP repository to PostgreSQL and hydrating a fresh `--no-local-state` SQLite workspace from PostgreSQL, `scripts/dump-graph.mjs` outputs and `__tests__/helpers/row-sample-oracle.ts` checks must match local SQLite 100%. | `__tests__/postgres-parity-pg.test.ts`, `__tests__/stateless-writer-pg.test.ts` |
| `REQ-PAR-04` | **Canonical Edge Ordering & `INT8` Type Fidelity:** All edge queries must return rows ordered identically to `compareEdgesCanonical` (`(kind, endpoint, line_key, col_key)` numeric sort), and all PostgreSQL `BIGINT`/`COUNT(*)` results must deserialize as JS `number` via a pool-scoped `OID 20` parser. | `__tests__/postgres-parity-pg.test.ts` |
| `REQ-PAR-05` | **Bulk Write Scale, Idempotency & Edge-Case Safety:** Bulk mutations must use columnar `UNNEST` (`<= 30` bind parameters regardless of row count) with `ON CONFLICT DO UPDATE` idempotency, strip `\u0000` NUL bytes from text values, and respect PostgreSQL's 2,704-byte B-tree index entry limit on long `qualified_name` identifiers. | `__tests__/postgres-edge-cases-pg.test.ts` |
| `REQ-PAR-06` | **Epoch Fencing & Crash Convergence:** `PostgresJobLedger` + metadata CAS must enforce single-writer monotonic `writer_epoch` fencing via `SELECT ... FOR NO KEY UPDATE` (serializing writers without blocking `FOR KEY SHARE` child FK inserts), surviving mid-push failures across all 7 `SPANNERCG_TEST_*` crash points and converging on subsequent `sync`. | `__tests__/registry-ledger-pg.test.ts`, `__tests__/registry-chaos-pg.test.ts` |

---

## 3. AWS RDS Readiness & Security Requirements (`REQ-AWS` / `REQ-SEC`)

| ID | Requirement | Mechanical Verification |
|---|---|---|
| `REQ-AWS-01` | **Least-Privilege Non-Superuser Execution:** All runtime DDL and DML (`setup`, `index`, `sync`, `drop-repo`, attached MCP reads) must succeed under a non-superuser, non-`CREATEDB` writer role (`GRANT CONNECT, CREATE ON DATABASE ...`), and read-only attached engineer sessions must succeed under a `SELECT`-only reader role. | `__tests__/helpers/pg-test-env.ts` (`appUrl` & `readerUrl` roles) + `__tests__/aws-rds-readiness-pg.test.ts` |
| `REQ-AWS-02` | **Transaction-Pooler Compatibility (AWS RDS Proxy / PgBouncer):** Zero reliance on session-pinned state (`SET search_path`, session `PREPARE` across checkout boundaries, or session advisory locks). Every query must explicitly schema-qualify tables via `quotePgSchema()`. | `__tests__/postgres-architecture-guards.test.ts` + `.github/workflows/postgres-ci.yml` (`pgbouncer` transaction-mode job) |
| `REQ-AWS-03` | **TLS & Dynamic IAM Token Auth:** Support `sslmode` (`disable`, `prefer`, `require`, `verify-ca`, `verify-full`) + `PGSSLROOTCERT`, and support `SPANNERCG_POSTGRES_PASSWORD_CMD` via `pg.Pool`'s async `password: () => Promise<string>` callback so 15-minute `aws rds generate-db-auth-token` credentials rotate seamlessly on new connections without restarting the daemon. | `__tests__/aws-rds-readiness-pg.test.ts` (TLS + live `ALTER ROLE ... PASSWORD` rotation test) |
| `REQ-SEC-01` | **SQL Identifier Injection Prevention:** Dynamic schema identifiers must pass exclusively through `quotePgSchema()` in `src/backends/postgres/pg-ident.ts` with strict regex allowlisting. | `__tests__/postgres-architecture-guards.test.ts` + unit fuzz tests |
| `REQ-SEC-02` | **Secret Redaction & Non-Secret Machine Config:** `~/.config/spannercg/config.json` stores connection coordinates without plaintext passwords by default; URI userinfo (`postgresql://user:secret@host/db`) is scrubbed to `***` across all errors, CLI output, and portal UI. | `__tests__/postgres-secret-redaction.test.ts` |
| `REQ-SEC-03` | **Zero GCP Egress & Zero Coverage/Skip Regression:** Running `backend: 'postgres'` under `egress-guard.cjs` + `GOOGLE_APPLICATION_CREDENTIALS=/nonexistent` + poison `gcloud` stub makes zero GCP/ADC calls; all Postgres TS modules maintain `>= 90%` line/function and `>= 85%` branch coverage; `pg-gate.cjs` enforces `0` skipped/todo tests. | `vitest --coverage`, `egress-guard.cjs`, `scripts/ci/pg-gate.cjs` |

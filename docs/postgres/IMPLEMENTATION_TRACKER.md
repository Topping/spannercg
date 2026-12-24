# PostgreSQL Backend Implementation & Parity Tracker

Living status ledger for AI agents working on `Topping/spannercg`. Update this file in the same commit whenever a phase milestone or `*-pg.test.ts` parity suite is completed.

**Upstream Baseline:** `v0.1.19` (`e647ecc`)

---

## 1. Phase Roadmap & Gate Status

| Phase | Milestone | Status | Verification Gate |
|---|---|---|---|
| **Phase 0** | **AI Development Harness & Mechanical Guardrails** (`AGENTS.md`, `docs/postgres/*`, `check-upstream-diff.mjs`, `pg-gate.cjs`, `pg-test-env.ts` ephemeral `pg_ctl` + AWS RDS role simulator, `postgres-architecture-guards.test.ts`, `postgres-ci.yml`, `upstream-sync.yml`) | **COMPLETE** | `verify:fork:unit` + `npm run test:pg` (PostgreSQL 18.7 ephemeral `pg_ctl` inside sandbox) verified green (`15 / 120` upstream LOC budget) |
| **Phase 1** | **Core Data Plane & Choke-Point Seams** (`pg-ident.ts`, `pg-pool.ts`, `schema.graph.pg.sql`, `schema.registry.pg.sql`, `postgres-graph-store.ts`, `postgres-registry-store.ts`, `postgres-job-ledger.ts`, `postgres-preflight.ts`, `type-conformance.ts`, + upstream factory/profile/ledger/preflight hooks) | **COMPLETE** | `index`, `sync`, `sync --no-local-state`, `repos`, `drop-repo`, and `spannercg_explore` verified green against real PostgreSQL (`7` `*-pg.test.ts` suites, `77 / 120` upstream LOC budget) |
| **Phase 2** | **Triple-Oracle Parity, Omni-Mirror Suites & Chaos Soak** (Port behavioural `*-omni.test.ts` suites to `*-pg.test.ts`, `dump-graph.mjs` + `row-sample-oracle.ts`, `SPANNERCG_NO_SEARCH_SHIM=1` fallback, 7-point crash soak) | **COMPLETE** | All deterministic `*-pg.test.ts` + chaos soak pass on PG 18, PG 19, and PgBouncer transaction mode (`22` `*-pg.test.ts` suites — `21` deterministic + 15-round `registry-chaos-pg.test.ts` soak — verified green locally on PostgreSQL 18.7 and wired in `postgres-ci.yml` across PG 18, PG 19, and PgBouncer transaction mode; `77 / 120` upstream LOC budget) |
| **Phase 3** | **Setup UX, Preflight, Portal & AWS RDS Readiness** (`src/setup/postgres.ts`, `postgres-preflight.ts`, portal badge, TLS CA + `SPANNERCG_POSTGRES_PASSWORD_CMD` live token rotation + non-superuser/reader role suite) | **COMPLETE** | `src/setup/postgres.ts`, `connect` + least-privilege `readerUrl` attach, `postgres-setup-pg.test.ts`, `engineer-attach-pg.test.ts`, clean-room `full-journey-pg.test.ts`, live TLS/IAM/pooler `aws-rds-readiness-pg.test.ts`, and exhaustive `postgres-secret-redaction.test.ts` verified green (`25` deterministic PG suites + chaos soak = `26` total `*-pg.test.ts` suites; `96 / 120` upstream LOC budget) |
| **Phase 4** | **Self-Hosted & AWS Deployment Templates** (`deploy/docker-compose.postgres.yml`, AWS RDS/Aurora reference config & operational docs `POSTGRES.md`) | **COMPLETE** | End-to-end compose smoke + full `npm run verify:fork` + bundle build check (`deploy/docker-compose.postgres.yml`, `deploy/postgres/*`, `deploy/aws-rds/*`, `POSTGRES.md`, `docs/postgres/POSTGRES.md`, and `__tests__/postgres-deploy-templates.test.ts` landed; `96 / 120` upstream LOC budget) |

---

## 2. Upstream `*-omni.test.ts` -> `*-pg.test.ts` Parity Matrix

Upstream maintains 20 `*-omni.test.ts` suites. Every remote-backend behavioral suite MUST have a real-PostgreSQL counterpart (while Spanner-wire-only suites are explicitly dispositioned):

| Upstream Omni Suite | Disposition for PostgreSQL | Target `*-pg.test.ts` Suite | Status |
|---|---|---|---|
| *(Phase 0 Harness Self-Test)* | Ephemeral `pg_ctl`, non-superuser/reader roles, dynamic password callback, `egress-guard.cjs`, oracle SQL adapter | `__tests__/harness-smoke-pg.test.ts` | **PHASE 0** |
| *(Phase 1 Pool, Graph & Gate Suites)* | Shared `pg.Pool` TLS/IAM rotation, `PostgresGraphStore` data plane, and end-to-end Phase 1 CLI/MCP gate (`index`, `sync`, `sync --no-local-state`, `repos`, `drop-repo`, `spannercg_explore`) | `__tests__/postgres-pool-pg.test.ts`, `__tests__/postgres-graph-store-pg.test.ts`, `__tests__/phase1-gate-pg.test.ts` | **COMPLETE (P1)** |
| *(New — Triple-Oracle Parity & Search Fallback)* | Multi-language + SCIP triple-oracle parity (`local SQLite` <-> `PostgreSQL` <-> product delta-hydrated `--no-local-state` SQLite scratch & full PostgreSQL-read-API-reconstructed SQLite mirror via `dump-graph.mjs` + `row-sample-oracle.ts`), `SPANNERCG_NO_SEARCH_SHIM=1` server-side `tsvector` + `pg_trgm` `LIKE` fallback, `compareEdgesCanonical` & `OID 20` `BIGINT` JS `number` fidelity (`REQ-PAR-03`, `REQ-PAR-04`) | `__tests__/postgres-parity-pg.test.ts` | **COMPLETE (P2A)** |
| `full-journey-omni.test.ts` | **Must Port** (setup -> census -> index -> MCP explore -> syncrouter invalidation -> TCP drop/recover -> drop-repo -> re-index) | `__tests__/full-journey-pg.test.ts` | **COMPLETE (P3)** |
| `stateless-writer-omni.test.ts` | **Must Port** (`--no-local-state` delta hydration & natural-key parity) | `__tests__/stateless-writer-pg.test.ts` | **COMPLETE (P2A)** |
| `stored-source-omni.test.ts` | **Must Port** (`--store-source` `file_contents` remote code serving & secret redaction) | `__tests__/stored-source-pg.test.ts` | **COMPLETE (P2A)** |
| `scip-sync-omni.test.ts` | **Must Port** (SCIP overlay push & incremental sync) | `__tests__/scip-sync-pg.test.ts` | **COMPLETE (P2A)** |
| `cli-cross-repo-omni.test.ts` | **Must Port** (CLI cross-repo symbol def/ref queries) | `__tests__/cli-cross-repo-pg.test.ts` | **COMPLETE (P2)** |
| `cross-repo-mcp-omni.test.ts` | **Must Port** (MCP cross-repo resolution via `RepoRouter` & `RegistryStore`) | `__tests__/cross-repo-mcp-pg.test.ts` | **COMPLETE (P2)** |
| `cross-repo-failures-omni.test.ts` | **Must Port** (graceful degradation when sibling repo schema missing/unreachable) | `__tests__/cross-repo-failures-pg.test.ts` | **COMPLETE (P2)** |
| `multi-repo-explore-omni.test.ts` | **Must Port** (shared `pg.Pool` serving multiple repo schemas via `RepoRouter`) | `__tests__/multi-repo-explore-pg.test.ts` | **COMPLETE (P2)** |
| `drop-repo-omni.test.ts` | **Must Port** (`DROP SCHEMA CASCADE` + registry purge + immediate re-index) | `__tests__/drop-repo-pg.test.ts` | **COMPLETE (P2A)** |
| `engineer-attach-omni.test.ts` | **Must Port** (read-only engineer attach using least-privilege reader role) | `__tests__/engineer-attach-pg.test.ts` | **COMPLETE (P3)** |
| `omni-setup.test.ts` | **Must Port** (`spannercg setup --backend postgres` & `connect` wizard flows) | `__tests__/postgres-setup-pg.test.ts` | **COMPLETE (P3)** |
| `registry-plumbing-omni.test.ts` | **Must Port** (`ensureRepo`, `listRepos`, `getRepo`, `purgeRepo`) | `__tests__/registry-plumbing-pg.test.ts` | **COMPLETE (P1)** |
| `registry-data-plane-omni.test.ts` | **Must Port** (`pushFileBundles`, `PENDING_RECEIPT_FINGERPRINT` crash safety, `lookupSymbol`) | `__tests__/registry-data-plane-pg.test.ts` | **COMPLETE (P1)** |
| `registry-ledger-omni.test.ts` | **Must Port** (`PostgresJobLedger` epoch claim, heartbeat, stale takeover, planned-file heal) | `__tests__/registry-ledger-pg.test.ts` | **COMPLETE (P1)** |
| `registry-job-lifecycle-omni.test.ts` | **Must Port** (end-to-end job states & event audit trail) | `__tests__/registry-job-lifecycle-pg.test.ts` | **COMPLETE (P2)** |
| `registry-drift-chain-omni.test.ts` | **Must Port** (sequential commit drift & incremental receipt reconciliation) | `__tests__/registry-drift-chain-pg.test.ts` | **COMPLETE (P2)** |
| `registry-failure-matrix-omni.test.ts` | **Must Port** (fenced zombie writer rejection across push stages) | `__tests__/registry-failure-matrix-pg.test.ts` | **COMPLETE (P2)** |
| `registry-chaos-omni.test.ts` | **Must Port** (seeded multi-round random crash-point convergence soak) | `__tests__/registry-chaos-pg.test.ts` | **COMPLETE (P2)** |
| `spanner-push-auto-omni.test.ts` & `spanner-shard-omni.test.ts` | **Must Port** (multi-process sharded worker push against shared Postgres schema) | `__tests__/postgres-sharded-push-pg.test.ts` | **COMPLETE (P2)** |
| `batchwrite-byte-cap-omni.test.ts` & `batchwrite-recovery-omni.test.ts` | **Replace with PG Bulk Edge-Case Suite** (Spanner `MutationGroup` 10MB/80k-mod stream is Spanner-specific; replace with Postgres >65,535-param `UNNEST`, `\u0000` NUL byte, >2,704-byte `qualified_name`, and retry-idempotency suite) | `__tests__/postgres-edge-cases-pg.test.ts` | **COMPLETE (P2)** |
| *(New — AWS RDS & Security)* | Non-superuser/reader roles, TLS CA verification, dynamic `SPANNERCG_POSTGRES_PASSWORD_CMD` rotation, secret redaction | `__tests__/aws-rds-readiness-pg.test.ts`, `__tests__/postgres-secret-redaction.test.ts` | **COMPLETE (P3)** |

# PostgreSQL Backend Architecture & Translation Guide

Complementing [`POSTGRES_FEASIBILITY_STUDY.md`](../../POSTGRES_FEASIBILITY_STUDY.md), this document records the **authoritative architectural decisions** for the fork implementation, including refinements uncovered during Phase 0 codebase auditing.

---

## 1. Choke-Point Adapter Seam (Option A Refined)

All high-level orchestrators (`src/index.ts`, `src/db/spanner-push*.ts`, `src/db/spanner-hydrate.ts`, `src/registry/registry-push.ts`, `src/registry/drop-repo.ts`, `src/mcp/repo-router.ts`, `src/portal/collect.ts`) remain **100% unmodified**. We intercept at four thin seams:

1. **Connection Profile (`src/db/connection-profile.ts` & `src/setup/global-config.ts`):**
   - Extend `SpannerBackendKind = 'cloud' | 'omni' | 'postgres'`.
   - Add `{ readonly backend: 'postgres'; readonly postgresUrl: string; readonly instance: 'postgres'; readonly project: 'postgres' }` (and non-secret coordinate serialization in `config.json`).
   - **Critical guard compliance:** Never reuse `.endpoint` for PostgreSQL — `__tests__/architecture-guards.test.ts:53-74` restricts `.endpoint` reads across `src/`, and `endpoint` semantically means plaintext loopback gRPC Omni.
2. **Graph Data Plane (`SpannerStore.open` / `SpannerStore.create` in `src/db/spanner-store.ts`):**
   - `if (opts.backend === 'postgres') return openPostgresGraphStore(opts) as unknown as SpannerStore;`
   - Backed at compile time by `src/backends/postgres/type-conformance.ts` verifying `PostgresGraphStore implements PublicSurface<SpannerStore>`.
3. **Registry Data Plane (`RegistryStore.open` / `RegistryStore.create` in `src/registry/registry-store.ts`):**
   - `if (cfg.backend === 'postgres') return openPostgresRegistryStore(cfg) as unknown as RegistryStore;`
   - Backed at compile time by `PostgresRegistryStore implements PublicSurface<RegistryStore>`.
4. **Job Ledger Seam (`src/registry/job-ledger.ts`):**
   - **Refinement over Feasibility Study §3 #6:** `JobLedger` issues GoogleSQL (`CURRENT_TIMESTAMP()`, `TIMESTAMP_DIFF(..., MILLISECOND)`) and relies on Spanner's implicit wound-wait read locks (`SELECT` without `FOR UPDATE`). Do **not** regex-rewrite GoogleSQL inside `runTransaction()`.
   - Instead, `PostgresRegistryStore` exposes an optional symbol/property `readonly postgresJobLedger: PostgresJobLedger`, and `JobLedger`'s 7 public methods (`claim`, `fastForwardEpoch`, `transition`, `heartbeat`, `persistPlannedFiles`, `fail`, `commitPoint`) delegate in 1 line each when present.
   - `PostgresJobLedger` executes native PostgreSQL transactions (`BEGIN` -> `SELECT ... FROM "<reg>".repos WHERE repo_id = $1 FOR NO KEY UPDATE` -> `EXTRACT(EPOCH FROM (clock_timestamp() - heartbeat_at)) * 1000` -> `COMMIT`), giving deterministic single-writer fencing without blocking `FOR KEY SHARE` foreign-key locks from concurrent `pushFileBundles` child inserts, and with zero SQL-transpilation fragility.

---

## 2. Single-Database Schema-per-Repo Layout

```text
PostgreSQL Database (e.g. "spannercg")
 ├── Schema "codegraph_registry"   (or "codegraph_registry_<slug>" for custom registryDatabase)
 │    ├── repos
 │    ├── registry_files           (FK -> repos ON DELETE CASCADE)
 │    ├── symbol_defs              (FK -> repos ON DELETE CASCADE; receipt-last before registry_files)
 │    ├── symbol_refs              (FK -> repos ON DELETE CASCADE; receipt-last before registry_files)
 │    ├── index_jobs               (FK -> repos ON DELETE CASCADE; 90-day opportunistic GC in claim())
 │    ├── job_planned_files        (FK -> index_jobs ON DELETE CASCADE)
 │    └── job_events               (FK -> index_jobs ON DELETE CASCADE)
 │
 ├── Schema "cg-acme-payments"     (1 schema per indexed repository)
 │    ├── schema_versions
 │    ├── files
 │    ├── file_contents            (FK -> files(path) ON DELETE CASCADE)
 │    ├── nodes
 │    ├── edges                    (PK(id, target, kind, line_key, col_key); FK(id) -> nodes(id) ON DELETE CASCADE; NO FK on target!)
 │    ├── unresolved_refs
 │    ├── name_segment_vocab
 │    └── project_metadata
 └── ...
```

- **Why no FK on `edges.target`:** Matches Spanner's `FOREIGN KEY (target) REFERENCES nodes (id) NOT ENFORCED` (`src/db/schema.spanner.sql:108`), allowing multi-process sharded slab pushes (`spanner-push-auto.ts`) to upsert `nodes` and `edges` across independent file shards without target-ordering deadlocks or FK violations.
- **Instant Drop:** `dropDatabase()` executes `DROP SCHEMA IF EXISTS "<schema>" CASCADE`, completing atomically in milliseconds with zero Omni zombie-resurrection loops.

---

## 3. Search & Graph Traversal Strategy

1. **Full-Text Search:**
   - **Default Serving Path:** `SearchShim` (`src/db/search-shim.ts`) streams `nodes` once into local `node:sqlite` FTS5 — **100% unchanged and byte-identical BM25 ranking to local SQLite**.
   - **Server-Side Fallback (`SPANNERCG_NO_SEARCH_SHIM=1`):** Generated `tsvector` column + `GIN` index (`ts_rank_cd`) for token/prefix search, plus lowercased `name_lower LIKE ... ESCAPE '\'` and `lower(qualified_name) LIKE ... ESCAPE '\'` substring fallback accelerated by optional `pg_trgm` `gin_trgm_ops` GIN indexes (`idx_nodes_name_trgm` and `idx_nodes_qname_trgm`) when the extension is available.
2. **2-Hop Graph Neighborhood (`gqlNeighborhoodIdsMulti`):**
   - Implemented as a single index-only-scan `WITH seeds AS (...), hop1 AS (...), hop2 AS (...)` SQL `UNION` over `edges` PK `(id, ...)` and `idx_edges_target_kind (target, kind)`.
   - Keep `gqlNeighborhoodIds(id)` defined as a wrapper calling `gqlNeighborhoodIdsMulti([id])` so feature detection in `src/context/index.ts:470` enables batched remote wave hoisting.

---

## 4. AWS RDS / Aurora & RDS Proxy Design

To guarantee seamless operation when pointed at AWS RDS or RDS Proxy without needing live AWS infrastructure during daily development:
1. **Connection Pool (`pg-pool.ts`):**
   - Shared singleton `pg.Pool` keyed by normalized connection profile (`max: Number(env.SPANNERCG_PG_POOL_MAX ?? 16)`).
   - Supports `ssl` configuration derived from `sslmode` + `PGSSLROOTCERT`.
   - Supports `password: async () => string`: when `SPANNERCG_POSTGRES_PASSWORD_CMD` is configured (e.g. `aws rds generate-db-auth-token ...`), executes the command with a short timeout and caches the token briefly (e.g. 5–10 min, well inside RDS IAM's 15-min TTL, clearing cache on `28P01` auth error).
2. **Transaction-Pooler Discipline:**
   - Every single query uses `"${quotePgSchema(this.schema)}".table_name`.
   - No `SET search_path`, no `LISTEN/NOTIFY`, no session-scoped prepared statement names that assume connection affinity across transactions.
3. **Runtime Operator Tuning Knobs:**
   - `SPANNERCG_PG_POOL_MAX`: Maximum connections in the shared process-wide `pg.Pool` (default `16`).
   - `SPANNERCG_PG_UNNEST_MAX_BYTES`: Per-`UNNEST` statement UTF-8 payload ceiling alongside row-count caps so multi-MiB source bodies or docstrings never approach V8 string or PostgreSQL wire limits (default `33554432` / `32 MiB`; always emits at least 1 row per chunk).
   - `SPANNERCG_PG_GQL_TIMEOUT_MS`: Transaction-local `statement_timeout` (applied via `set_config('statement_timeout', ..., true)`, resetting automatically on `COMMIT`/`ROLLBACK`) bounding server-side directed closure and shortest-path flow-witness traversals (default `30000` ms, `100` ms minimum floor).

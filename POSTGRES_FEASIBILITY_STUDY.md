# SpannerCG Non-Spanner Backend (PostgreSQL) Feasibility Study

**Baseline analyzed:** `@google-cloud/spannercg` `v0.1.19` (commit `e647ecc`, ~102,400 LOC TypeScript/SQL + Rust `codegraph-kernel`)  
**License:** MIT (`Copyright (c) 2026 Google LLC`, `Copyright (c) 2026 Colby Mchenry`)  
**Target goal:** Enable running SpannerCG against standard PostgreSQL (self-hosted Docker/bare-metal, AWS RDS / Aurora, Kubernetes, Azure, Neon, Supabase, etc.) while keeping divergence from fast-moving upstream `main` near zero.

---

## 1. Executive Summary & Verdict

### Verdict: **Highly Feasible — Low Upstream Friction, Zero Exotic Extensions Required**

Porting SpannerCG's remote shared backend from Google Cloud Spanner to **vanilla PostgreSQL (14+)** is **completely feasible**, requires **no third-party PostgreSQL extensions** (neither `pgvector` nor Apache AGE is required; only built-in `pg_trgm` is optionally useful for server-side fallback search), and can be maintained in a downstream fork with **fewer than 100 lines of diff across 5–6 existing upstream files**.

At first glance, SpannerCG appears tightly coupled to Cloud Spanner Enterprise features: the setup wizard enforces `ENTERPRISE` / `ENTERPRISE_PLUS` edition (`src/setup/wizard.ts:249-256`), and `src/db/schema.spanner.sql` declares Spanner `INTERLEAVE IN PARENT` tables, `TOKENLIST` full-text indexes (`SEARCH()` / `SCORE()` / `SEARCH_SUBSTRING()`), and an ISO GQL `CREATE PROPERTY GRAPH cg_graph`.

**A line-by-line audit of the codebase reveals why the actual coupling is far shallower and much cleaner:**

1. **"Local Index, Remote Serve" Architecture (Inherited from SQLite `CodeGraph`):**  
   SpannerCG is derived from Colby Mchenry's local-first SQLite `codegraph`. **All parsing, AST extraction (30+ languages via Rust `codegraph-kernel` and WASM Tree-sitter), framework synthesis, SCIP compiler-verified overlays, and multi-pass reference resolution still execute 100% locally against Node 22.16+'s built-in `node:sqlite` (`src/db/schema.sql`, `src/db/queries.ts`).** Even in stateless CI mode (`--no-local-state` / `--ephemeral`), SpannerCG builds a temporary SQLite database in `$TMPDIR` and copies the finished, immutable graph rows out at the publish boundary (`pushToSpanner`).
2. **Full-Text Search Parity Is Already Solved Client-Side via `SearchShim`:**  
   In attach/serving mode (`CodeGraph.openAttachedFromConfig`, `src/index.ts:567`), SpannerCG **already bypasses Spanner's `SEARCH()`/`SCORE()` engine** by streaming `SELECT ... FROM nodes` once at startup into `SearchShim` (`src/db/search-shim.ts`) — an embedded `:memory:` or `$TMPDIR` `node:sqlite` FTS5 database — to guarantee 100% byte-identical BM25 ranking parity with local SQLite. A PostgreSQL backend inherits `SearchShim` unchanged for free, needing PostgreSQL `tsvector` + `pg_trgm` only as a fallback when `SPANNERCG_NO_SEARCH_SHIM=1`.
3. **Zero Vector Embeddings Anywhere:**  
   Despite a leftover `VectorError` class in `src/errors.ts:152`, SpannerCG uses **zero vector embeddings or LLM/Vertex AI APIs** (`src/mcp/tools.ts:2990` explicitly notes *"deterministic, no embeddings"*, relying on FTS5 + Personalized PageRank + SCIP edges). `pgvector` is not needed.
4. **Property Graph / ISO GQL Surface Is Minimal in Production:**  
   Out of 9 `gql*` methods on `SpannerStore` (`src/db/spanner-store.ts:2850-3062`), **4 are already plain relational SQL**, and **7 of the 9 are never called anywhere in `src/`** (superseded by client-side lockstep BFS in `src/mcp/tools.ts:2412` and `StaticSubgraphStore` replay). The **only** actual `GRAPH cg_graph` GQL query invoked at runtime is `gqlNeighborhoodIdsMulti` (≤2-hop undirected neighbor ID lookup), which translates to ~15 lines of standard SQL joins on `edges` — no Apache AGE or graph extension needed.
5. **All Remote SQL & SDK Calls Are Confined to 3–4 Files:**  
   Upstream already enforces strict isolation in `__tests__/architecture-guards.test.ts`: **only `src/db/spanner-client.ts` imports `@google-cloud/spanner`**, and **100% of remote SQL queries, transactions, and mutations live in just 3 files**: `src/db/spanner-store.ts`, `src/registry/registry-store.ts`, and `src/registry/job-ledger.ts`.
6. **Upstream Development Churn Concentrates Outside the Storage Layer:**  
   Over half of the repository (~49,500 LOC + `codegraph-kernel/` Rust) and >55% of git file touches occur in `src/extraction/` and `src/resolution/`, which have **zero Spanner imports or awareness**.

---

## 2. How SpannerCG Actually Works (Data Flow & Boundaries)

Understanding SpannerCG's three runtime workflows explains why replacing Spanner does not touch the compiler/indexing core:

```mermaid
flowchart TD
    subgraph Agnostic["100% Backend-Agnostic Core (~85% of Repo)"]
        AST["Rust codegraph-kernel + WASM Tree-sitter\n(src/extraction/, codegraph-kernel/)"]
        SCIP["SCIP Compiler Overlay\n(src/extraction/scip-adapter.ts)"]
        RES["Multi-Pass Reference & Framework Resolver\n(src/resolution/)"]
        SQLITE[("Local / $TMPDIR SQLite\nnode:sqlite + FTS5\n(src/db/schema.sql, queries.ts)")]
        MCP["MCP Daemon, Proxy, Tools & Context Builder\n(src/mcp/, src/context/, src/graph/)"]
        SHIM[("SearchShim (node:sqlite FTS5)\n& BatchingStore Memo\n(src/db/search-shim.ts, batching-store.ts)")]
    end

    subgraph Seam["Async Storage & Coordination Seam"]
        PUSH["Push & Delta Hydration Orchestrators\n(spanner-push*.ts, spanner-hydrate.ts, registry-push.ts)"]
        GSTORE["Graph Data Plane\n(GraphStore + writer/hydrate extensions)"]
        RSTORE["Registry & Job Ledger Plane\n(RegistryStore + JobLedger)"]
    end

    subgraph Backend["Pluggable Remote Backend"]
        SPANNER[("Cloud Spanner / Spanner Omni\n(spanner-client.ts, spanner-store.ts,\nregistry-store.ts)")]
        PG[("PostgreSQL 14+ (Proposed)\nSingle DB: 'registry' schema +\n'cg_<repo>' schema per repo")]
    end

    AST --> SQLITE
    SCIP --> SQLITE
    RES <--> SQLITE
    SQLITE <-->|"index / sync / hydrate"| PUSH
    PUSH --> GSTORE
    PUSH --> RSTORE

    MCP --> SHIM
    SHIM -->|"GraphStore async reads"| GSTORE
    MCP -->|"RepoRouter / listRepos"| RSTORE

    GSTORE --> SPANNER
    RSTORE --> SPANNER
    GSTORE -.->|"New adapter"| PG
    RSTORE -.->|"New adapter"| PG
```

### The Two Remote Logical Databases
SpannerCG stores remote state across two logical schemas:
1. **The Shared Catalog / Registry (`codegraph-registry` — `src/registry/schema.registry.sql`):**
   - **Repo Directory (`repos`)**: Maps `repo_id` (e.g., `acme/payments-service`, committed in `spannercg.json`) to its `graph_database` name (`cg-acme-payments-service`), `head_sha`, `languages`, `artifact_policy`, `writer_epoch`, and `active_job_id`.
   - **Cross-Repo SCIP Symbol Catalog (`registry_files`, `symbol_defs`, `symbol_refs`)**: Stores normalized global SCIP symbol SHA-256 hashes (`BYTES(32)`) so cross-repo definition/reference lookups resolve across repositories.
   - **Distributed Writer Coordination Ledger (`index_jobs`, `job_planned_files`, `job_events`)**: Enforces single-writer leases per repo via monotonically increasing `writer_epoch`, TTL heartbeats (`HeartbeatRunner`), and crash-takeover planned-file healing.
2. **Per-Repo Graph Store (`cg-<repo-slug>` — `src/db/schema.spanner.sql`):**
   - Holds one repository's `files`, optional `file_contents` (for checkout-free remote code reading when `--store-source` is enabled), `nodes`, `edges`, `unresolved_refs` (for stateless incremental retry), `name_segment_vocab`, and `project_metadata` (including `writer_epoch:<repoId>` fence and precomputed `agg_*` stats).

---

## 3. Complete Inventory of Spanner & GCP Touchpoints

### Module Size vs. Coupling Overview

| Subsystem | LOC (`src/`) | Git File Touches | Spanner / GCP Coupling | Impact on Fork |
|---|---:|---:|---|---|
| `codegraph-kernel/` (Rust) | ~12,000 | Low (stable) | **None** | **0 edits** |
| `src/extraction/` | 25,958 | **92 (Highest)** | **None** (writes to local SQLite) | **0 edits** |
| `src/resolution/` | 23,543 | **42 (2nd Highest)** | **None** (reads/writes local SQLite) | **0 edits** |
| `src/mcp/` | 11,601 | 28 | **Indirect only** (`RepoRouter` opens `RegistryStore`; `tools.ts` checks optional `getRemoteGraphOps()`) | **0 edits** (if factory seam used) |
| `src/installer/` + `plugin/` | 3,829 | 17 | **None** (wires CLI MCP config into Claude, Cursor, Codex, Antigravity, etc.) | **0 edits** (unless renaming binary) |
| `src/context/` + `src/graph/` | 3,260 | 6 | **Duck-typed optional hooks** (`gqlNeighborhoodIdsMulti`, `searchNodesMulti`, `findNodesByNameSubstringMulti`) | **0 edits** |
| `src/portal/` | 2,640 | 7 | **Thin adapter in `collect.ts` only** (`render.ts`, `dashboard.ts`, `code-search.ts` use injected interfaces) | **0 edits** (if factory seam used) |
| `src/index.ts` (Facade) | 2,665 | 5 | Calls `SpannerStore.open`, `openOrCreateSpannerStore`, `RegistryStore.openOrCreate`, `JobLedger` | **0 edits** (if factory seam used) |
| `src/bin/codegraph.ts` (CLI) | 4,198 | 15 | `setup` / `connect` wizard dispatch (~25 lines) + error messages | **~25 lines** |
| `src/setup/` | 1,306 | 6 | **GCP-specific** (`gcloud.ts`, `wizard.ts`, `engineer.ts`) + **Non-GCP precedent** (`omni.ts`, `global-config.ts`) | **Add `src/setup/postgres.ts`** + ~15 lines in `global-config.ts` |
| `src/registry/` | 1,711 | 7 | **Direct Spanner SQL/SDK** in `registry-store.ts`, `job-ledger.ts`, `schema.registry.sql` | **Primary replacement target #1** |
| `src/db/` | 14,285 | 30 | **Split:** ~8,400 LOC is local SQLite/generic (`index.ts`, `queries.ts`, `sqlite-*.ts`, `search-shim.ts`, `batching-store.ts`, `memory-mirror.ts`); **~5,800 LOC is Spanner** (`spanner-*.ts`, `connection-profile.ts`, `schema.spanner.sql`) | **Primary replacement target #2** |
| `terraform/` | ~1,800 | 3 | **100% GCP IaC** (Cloud Spanner, IAM, WIF, Cloud Run v2 + Cloud Scheduler) | **Add parallel `deploy/postgres/` or `terraform/aws/`** |

---

### Detailed File-by-File Touchpoint Audit

#### Tier 1: Direct Spanner SDK, gRPC Transport & GoogleSQL Files (Must Have PostgreSQL Counterparts)
1. **`src/db/spanner-client.ts` (700 LOC)**
   - **What it touches:** The **sole file in the repository** that imports `@google-cloud/spanner` and `google-gax` (`@grpc/grpc-js`), enforced by `__tests__/architecture-guards.test.ts:36-50`. Configures `Spanner` client instances, `Commit`/`BatchWrite` gRPC timeouts, and local Spanner Omni plaintext gRPC `/grpc.health.v1.Health/Check` probes.
   - **Postgres action:** Leave untouched for upstream compatibility; create `src/backends/postgres/pg-client.ts` wrapping a shared `pg.Pool` (pure-JS `pg` driver).
2. **`src/db/schema.spanner.sql` (207 LOC)**
   - **What it touches:** GoogleSQL DDL for per-repo graph databases (`schema_versions`, `files`, `file_contents`, `nodes`, `edges`, `unresolved_refs`, `name_segment_vocab`, `project_metadata`, `SEARCH INDEX nodes_search`, `PROPERTY GRAPH cg_graph`).
   - **Postgres action:** Create `src/backends/postgres/schema.graph.pg.sql` (standard PostgreSQL DDL inside a per-repo schema).
3. **`src/db/spanner-store.ts` (3,088 LOC)**
   - **What it touches:** Implements the 34-method async `GraphStore` read interface (`src/db/driver.ts`), batched read extensions (`getNodesByNames`, `searchNodesMulti`, `findNodesByNameSubstringMulti`, `getFileContents`, portal stats), streaming delta-hydration reads (`streamNodesBy*`), `BatchWrite` write/delete methods (`storeFileBundles`, `deleteFiles`, `insertEdges`, `putFileContents`), RW-transaction fencing (`casMetadata`, `stampMetadataAtomic`), `addSplitPoints`, and `gql*` queries.
   - **Postgres action:** Create `src/backends/postgres/postgres-graph-store.ts` implementing the identical public surface with native PostgreSQL queries, and add a 4-line dispatch in `SpannerStore.open()` / `SpannerStore.create()` when `opts.backend === 'postgres'`.
4. **`src/registry/schema.registry.sql` (102 LOC)**
   - **What it touches:** GoogleSQL DDL for `repos`, `registry_files`, `symbol_defs`, `symbol_refs`, `index_jobs` (with `ROW DELETION POLICY`), `job_planned_files`, `job_events`, `STORING` indexes, and `allow_commit_timestamp`.
   - **Postgres action:** Create `src/backends/postgres/schema.registry.pg.sql` inside schema `registry`.
5. **`src/registry/registry-store.ts` (719 LOC)**
   - **What it touches:** Catalog CRUD (`ensureRepo`, `listRepos`, `getRepo`, `purgeRepo`), SCIP symbol catalog `BatchWrite` (`pushFileBundles`, `getRegistryFiles`, `getExistingSymbolKeys`, `lookupSymbol`), and `runTransaction`.
   - **Postgres action:** Create `src/backends/postgres/postgres-registry-store.ts` and add a 4-line dispatch in `RegistryStore.open()` / `RegistryStore.create()`.
6. **`src/registry/job-ledger.ts` (382 LOC)**
   - **What it touches:** Runs 6 GoogleSQL queries and mutations (`@repo`, `CURRENT_TIMESTAMP()`, `TIMESTAMP_DIFF(..., MILLISECOND)`, `'spanner.commit_timestamp()'`) via `RegistryStore.runTransaction()`.
   - **Postgres action:** Either provide a thin `SpannerRwTransaction`-compatible transaction adapter in `PostgresRegistryStore.runTransaction()` (~70 LOC, requiring **0 edits** to `job-ledger.ts`!) or delegate `JobLedger` methods to a `PostgresJobLedger`.

#### Tier 2: Connection Configuration, Preflight & Setup Wizards (Small Choke-Point Extensions)
7. **`src/db/connection-profile.ts` (540 LOC)** & **`src/setup/global-config.ts` (176 LOC)**
   - **What they touch:** Define `SpannerBackendKind = 'cloud' | 'omni'`, `SpannerConnectionProfile`, `SPANNERCG_SPANNER_*` env resolution, and `~/.config/spannercg/config.json` serialization. Note that `parseOmniEndpoint` (`connection-profile.ts:89-197`) hard-restricts `omni` to plaintext loopback (`localhost`, `127.0.0.0/8`, `::1`).
   - **Postgres action:** Extend `SpannerBackendKind` to `'cloud' | 'omni' | 'postgres'`, supporting `SPANNERCG_POSTGRES_URL` (or `DATABASE_URL` / discrete `PGHOST`+SSL/IAM fields) in env and `~/.config/spannercg/config.json`.
8. **`src/db/spanner-preflight.ts` (187 LOC)**
   - **What it touches:** Classifies GCP ADC / OAuth (`gcloud auth application-default login`) and gRPC error codes into user hints; probes instance and database existence.
   - **Postgres action:** Add a `backend === 'postgres'` branch (~15 LOC) probing `SELECT 1` + schema existence and mapping Postgres error codes (`28P01` auth failure, `3D000` missing DB, `ECONNREFUSED`, TLS errors) into actionable hints.
9. **`src/setup/gcloud.ts` (121 LOC), `src/setup/wizard.ts` (307 LOC), `src/setup/engineer.ts` (269 LOC), `src/setup/omni.ts` (399 LOC)**
   - **What they touch:** `gcloud.ts` is the **only** file in the repo that invokes the `gcloud` binary (`gcloud auth list`, `gcloud projects list`, `gcloud spanner instances create --edition=ENTERPRISE`). `omni.ts` already proves the non-GCP pattern (enforced by `__tests__/architecture-guards.test.ts:76-81`: *"src/setup/omni.ts makes zero gcloud imports or subprocess calls"*).
   - **Postgres action:** Add `src/setup/postgres.ts` modeled directly on `src/setup/omni.ts` (`spannercg setup --backend postgres --url postgresql://...` and `spannercg connect --backend postgres`), bootstrapping the `registry` schema and saving `~/.config/spannercg/config.json`. Wire into `src/bin/codegraph.ts` (~25 LOC).

#### Tier 3: Remote Orchestrators & Consumers That Work **Unmodified** Behind the Store Seam
Because these modules talk exclusively to high-level methods on `SpannerStore` and `RegistryStore` (zero raw Spanner SQL, zero `@google-cloud/spanner` types), intercepting `SpannerStore.open/create` and `RegistryStore.open/create` allows **all of them to work on PostgreSQL with zero source modifications**:
- **`src/db/spanner-push.ts` (708 LOC)**: Diffs `store.getAllFiles()` fingerprints, calls `store.deleteFiles()`, `store.addSplitPoints()` (advisory, wrapped in `try/catch`), `store.storeFileBundles()`, `store.putFileContents()`, `store.insertEdges()`, and `store.setMetadata()`.
- **`src/db/spanner-push-auto.ts` (349 LOC) & `src/db/spanner-push-worker.ts` (83 LOC)**: Multi-process sharded push workers; serializes `SpannerConnectionProfile` via `SPANNERCG_PUSHW_PROFILE` JSON env var and calls `SpannerStore.open(...)` + `pushFileSlabs(...)`.
- **`src/db/spanner-hydrate.ts` (483 LOC)**: Stateless CI `--no-local-state` delta hydration; calls `store.getAllFiles()`, `store.streamNodesBy*()`, `store.getIncomingEdgesForFiles()`, etc., streaming straight into local SQLite.
- **`src/registry/registry-push.ts` (133 LOC)** & **`src/registry/drop-repo.ts` (244 LOC)**: High-level `RegistryStore` + `SpannerStore.dropDatabase()` callers. Note: `drop-repo.ts`'s zombie-burn loop is already gated strictly on `profile.backend === 'omni'` (`src/bin/codegraph.ts:1254`).
- **`src/db/attach-resolver.ts` (396 LOC)**, **`src/mcp/repo-router.ts` (328 LOC)**, **`src/mcp/source-provider.ts` (200 LOC)**, **`src/portal/collect.ts` (371 LOC)**, **`src/portal/code-search.ts` (485 LOC)**, **`src/index.ts` (2,665 LOC)**.

---

## 4. Deep-Dive Feature Mapping: Cloud Spanner vs. PostgreSQL 14+

### 4.1 Multi-Repository Tenancy: Database-per-Repo vs. **Schema-per-Repo (Recommended)**

In Cloud Spanner, SpannerCG creates one catalog database (`codegraph-registry`) and one database per indexed repository (`cg-<slug>`, truncated to 30 chars, `src/db/spanner-config.ts:154-157`) on a single Spanner instance.

On PostgreSQL, creating separate **physical databases** (`CREATE DATABASE "cg-..."`) has major operational drawbacks in cloud and enterprise environments:
- PostgreSQL TCP connections are pinned to a single database; serving 50 repos in `RepoRouter` (`HANDLE_CEILING = 64`) would require 50 separate `pg.Pool` connection pools.
- Managed proxies (**PgBouncer**, **AWS RDS Proxy**, **Supabase Supavisor**) route per fixed database, and CI writer roles rarely hold `CREATEDB` permissions.

**Recommended PostgreSQL Mapping — Single Database, Schema-per-Repo:**
- Use **one PostgreSQL database** (e.g., `spannercg`).
- Map `codegraph-registry` to a dedicated schema (`CREATE SCHEMA IF NOT EXISTS "codegraph_registry"` or `"registry"`).
- Map each repository's `graph_database` identifier (`cg-acme-payments-service`) to a **PostgreSQL schema** (`CREATE SCHEMA IF NOT EXISTS "cg-acme-payments-service"`).
- **Advantages:**
  1. **One shared `pg.Pool`** across the entire CLI, dashboard, or MCP daemon process (all 64 cached `RepoRouter` handles share a single 10-connection pool via schema-qualified table names `"cg-acme-payments-service".nodes`).
  2. **15 ms synchronous DDL creation** (vs. Spanner's 5–60 second async long-running `CreateDatabase` operation).
  3. **Instant, atomic `dropDatabase()`** via `DROP SCHEMA IF EXISTS "cg-acme-payments-service" CASCADE` — durable in milliseconds with zero zombie-resurrection races.
  4. **Works everywhere**: AWS RDS, Aurora Serverless v2, RDS Proxy, PgBouncer transaction pooling, Neon, Supabase, Kubernetes CloudNativePG, or a local Docker `postgres:17-alpine` container using a least-privilege role (`GRANT CREATE, USAGE ON DATABASE spannercg TO spannercg_writer` + read-only role for engineers).

### 4.2 Complete DDL & Feature Translation Matrix

| Cloud Spanner Feature Used | Where Used | Vanilla PostgreSQL 14+ Equivalent | Extensions Needed? |
|---|---|---|---|
| `INTERLEAVE IN PARENT nodes ON DELETE CASCADE` (`edges`, `file_contents`, `registry_*`, `job_*`) | `schema.spanner.sql:52,110`<br>`schema.registry.sql:33,44,59,82,91,102` | Standard `FOREIGN KEY (...) REFERENCES parent(...) ON DELETE CASCADE` + composite PK leading with parent key (`PRIMARY KEY (id, target, kind, line_key, col_key)`) for B-tree locality | **None** |
| `FOREIGN KEY (target) REFERENCES nodes (id) NOT ENFORCED` | `schema.spanner.sql:108` | **Omit FK on `edges.target`** (keep `idx_edges_target_kind ON edges(target, kind)`). Preserves 3-stage slab push & sharded worker independence without target-ordering FK errors | **None** |
| `name_lower STRING(MAX) AS (LOWER(name)) STORED` & `failed_tail ... STORED` | `schema.spanner.sql:58,125` | `name_lower TEXT GENERATED ALWAYS AS (lower(name)) STORED` & `failed_tail TEXT GENERATED ALWAYS AS (CASE WHEN status = 'failed' THEN name_tail ELSE NULL END) STORED` + `WHERE failed_tail IS NOT NULL` partial index | **None** (PG 12+) |
| `TOKENLIST` + `CREATE SEARCH INDEX nodes_search` (`SEARCH`, `SCORE`, `SEARCH_SUBSTRING`) | `schema.spanner.sql:76-80,185`<br>`spanner-store.ts:1039-1255` | **Primary path:** Already bypassed by `SearchShim` (`node:sqlite` FTS5, `src/db/search-shim.ts`)!<br>**Fallback path (`SPANNERCG_NO_SEARCH_SHIM=1`):** Stored `tsvector` generated columns + `GIN` index + `ts_rank_cd()`, plus `pg_trgm` (`gin_trgm_ops`) for `ILIKE` / substring search | **`pg_trgm`** (built-in standard contrib, optional fallback only) |
| `CREATE PROPERTY GRAPH cg_graph` + ISO GQL (`GRAPH cg_graph MATCH ...`) | `schema.spanner.sql:197-207`<br>`spanner-store.ts:2850-2983` | Standard SQL joins / `WITH RECURSIVE` CTEs (see §4.3 below — only `gqlNeighborhoodIdsMulti` is called in production!) | **None** (No Apache AGE needed) |
| `WHERE x IN UNNEST(@arr)` & `JOIN UNNEST(@pairs)` | Throughout `spanner-store.ts` & `registry-store.ts` | `WHERE x = ANY($1::text[])` and `JOIN unnest($1::text[], $2::text[]) AS m(segment, word)` | **None** |
| `BatchWrite` (`batchWriteAtLeastOnce` + `MutationGroup.upsert` / `deleteRows`) | `spanner-store.ts:2345`<br>`registry-store.ts:657` | Multi-row `UNNEST` bulk `INSERT INTO ... SELECT * FROM unnest(...) ON CONFLICT (...) DO UPDATE SET ...` and `DELETE FROM ... WHERE key = ANY($1)` inside standard transactions | **None** (Faster & simpler than Spanner) |
| `AddSplitPoints` (`DatabaseAdminClient.addSplitPoints`) | `spanner-store.ts:471`<br>`spanner-push.ts:311` | **No-op (`return 0`)**. Already treated as advisory in `spanner-push.ts:318` for Spanner Omni | **None** |
| `OPTIONS (allow_commit_timestamp = true)` + `'spanner.commit_timestamp()'` | `schema.registry.sql:25,78-80,97`<br>`job-ledger.ts`, `registry-store.ts` | `TIMESTAMPTZ` + `now()` (or `statement_timestamp()`). PostgreSQL has a single authoritative transaction clock | **None** |
| `ROW DELETION POLICY (OLDER_THAN(created_at, INTERVAL 90 DAY))` | `schema.registry.sql:83` | 1-line opportunistic cleanup inside `JobLedger.claim()`: `DELETE FROM index_jobs WHERE repo_id = $1 AND created_at < now() - INTERVAL '90 days'` | **None** (No `pg_cron` needed) |
| `CREATE INDEX ... STORING (col1, col2)` | `schema.registry.sql:46,62` | `CREATE INDEX ... INCLUDE (col1, col2)` (native covering index-only scans) | **None** (PG 11+) |
| `runTransactionAsync` (`casMetadata`, `stampMetadataAtomic`, `JobLedger`) | `spanner-store.ts:2217-2279`<br>`job-ledger.ts:70-341` | `BEGIN` -> `SELECT ... FOR UPDATE` (pessimistic row lock on `project_metadata` / `repos`) -> `INSERT/UPDATE` -> `COMMIT` | **None** |

### 4.3 Proof That No Graph Extension (Apache AGE) Is Needed for `cg_graph` / GQL

A critical finding of our call-site audit (`grep -rn "gql[A-Z]" src/`) is how little of `SpannerStore`'s GQL surface is actually used at runtime:

| Method on `SpannerStore` | Implementation in `spanner-store.ts` | Production Call Sites in `src/` | PostgreSQL Action |
|---|---|---|---|
| `gqlNeighborhoodIdsMulti(ids)` | 6 parallel 1-hop/2-hop `GRAPH cg_graph MATCH TRAIL` legs (`:2916`) | **2 call sites:** `BatchingStore.prefetchClosure` (`batching-store.ts:165`, skipped if `nodeCount > 25,000`) and `ContextBuilder` (`context/index.ts:1166`, `traversalDepth <= 2`) | **Implement with 1 standard SQL `UNION` query** over `edges(id, ...)` PK and `idx_edges_target_kind(target, kind)` (~15 lines of SQL; sub-10 ms on Postgres) |
| `gqlImplementerCounts(ids)` | **Already plain SQL:** `SELECT target AS node, COUNT(*) ... FROM edges WHERE target IN UNNEST(@ids) AND kind IN ('implements','extends') GROUP BY target` (`:3005`) | **1 call site:** `ToolHandler` (`src/mcp/tools.ts:2700`) | **1:1 SQL (`ANY($1::text[])`)** |
| `gqlNeighborhoodIds(id)` | Single-ID 6-leg GQL (`:2942`) | **0 call sites** (only presence-checked as truthy method property in `src/context/index.ts:470`!) | Delegate to `gqlNeighborhoodIdsMulti([id])` (keep method present so `context/index.ts:470` feature-detection activates remote wave hoisting!) |
| `gqlFlowWitnesses` & `gqlFlowWitnessesMulti` | `ANY SHORTEST ... ->{1,7}` (`:2850, :2882`) | **0 call sites** (replaced by lockstep client BFS in `src/mcp/tools.ts:2412`) | Optional `WITH RECURSIVE` CTE (depth ≤ 7 with `path text[]` cycle prevention) for 100% method parity |
| `gqlDirectedClosureIds` | `MATCH ANY ... ->{1,maxDepth}` (`:2967`) | **0 call sites** | Simple `WITH RECURSIVE` CTE (~10 lines of SQL) for method parity |
| `gqlSupertypeImplCounts`, `gqlSynthEdges`, `gqlHeuristicTouchIds` | **Already plain SQL** (`:2989, :3019, :3048`) | **0 call sites** | 1:1 SQL (`ANY($1::text[])`) |

For example, the **entire active GQL dependency** (`gqlNeighborhoodIdsMulti`) in PostgreSQL is simply:

```sql
WITH seeds AS (
  SELECT unnest($1::text[]) AS id
),
hop1 AS (
  SELECT e.target AS id FROM edges e JOIN seeds s ON e.id = s.id
  UNION
  SELECT e.id AS id FROM edges e JOIN seeds s ON e.target = s.id
),
hop2 AS (
  SELECT e.target AS id FROM edges e JOIN hop1 h ON e.id = h.id WHERE e.id <> e.target
  UNION
  SELECT e.id AS id FROM edges e JOIN hop1 h ON e.target = h.id WHERE e.id <> e.target
)
SELECT id FROM seeds
UNION SELECT id FROM hop1
UNION SELECT id FROM hop2;
```

Both `edges(id, ...)` (primary key) and `idx_edges_target_kind(target, kind)` cover every join via index-only scans in vanilla PostgreSQL!

### 4.4 Production Gotchas & Subtle Edge Cases to Handle in the Postgres Adapter

Our audit uncovered **five concrete PostgreSQL edge cases** that must be handled cleanly inside `src/backends/postgres/`:

1. **B-Tree Index Key Size Limit (2,704 bytes in Postgres vs. 8,192 bytes in Spanner):**
   - `SpannerStore` clamps indexed strings via `clampIndexedString(s, 2000)` (`src/db/spanner-store.ts:74`), which safely fits inside PostgreSQL's 2,704-byte B-tree page entry limit — **except for `qualified_name`**, which `nodeToRow` clamps to **4,000 bytes** (`clampIndexedString(node.qualifiedName, 4000)` at `spanner-store.ts:2426`)!
   - **Fix:** In `schema.graph.pg.sql`, either clamp `qualified_name` to `2,000` UTF-8 bytes or define `CREATE INDEX idx_nodes_qualified_name ON nodes (left(qualified_name, 2000))` (and query `WHERE left(qualified_name, 2000) = left($1, 2000) AND qualified_name = $1`), preventing `ProgramLimitExceeded` errors on minified/generated codebases.
2. **PostgreSQL 65,535 Bind-Parameter Protocol Ceiling on Bulk Upserts:**
   - A 22-column `nodes` multi-row `VALUES ($1, $2, ...)` insert hits PostgreSQL's `uint16` 65,535-parameter wire limit at just 2,979 rows.
   - **Fix:** Use PostgreSQL's columnar `UNNEST($1::text[], $2::text[], ...)` bulk upsert pattern! Passing 22 column arrays uses **exactly 22 bind parameters total** whether upserting 100 rows or 10,000 rows per slab, yielding ~50,000–100,000+ rows/sec throughput with full transactional safety.
3. **`BIGINT` (`INT8`) String Serialization in `node-postgres` (`pg`):**
   - PostgreSQL returns `BIGINT` columns (`start_line`, `size`, `modified_at`, `indexed_at`, and every `COUNT(*)`) as strings by default in `pg` (OID `20`), whereas Spanner's JSON mode returns JS `number`s and SpannerCG's internal arithmetic (`r.score + ...`, `startLine - 1`, `pct(scipEdges, verifiableEdges)`) requires `number`.
   - **Fix:** Configure a scoped `pg` `types` parser on the `PostgresClient` pool (`OID 20 -> Number(val)`) so all timestamps, line numbers, and aggregate counts match `SpannerStore`'s exact runtime types without mutating global `pg.types`.
4. **Embedded NUL Bytes (`0x00`) in `TEXT` Columns:**
   - PostgreSQL UTF-8 `TEXT` strictly rejects `0x00` bytes (`invalid byte sequence for encoding "UTF8": 0x00`), which can occasionally appear in `file_contents`, `docstring`, or `signature` if a partially binary file passes extension heuristics.
   - **Fix:** Strip `\u0000` (`s.includes('\0') ? s.replaceAll('\0', '') : s`) in the Postgres row-serialization helper.
5. **Preserving Zero-Native-Addon Bundling (`BUNDLING.md`):**
   - SpannerCG builds standalone platform archives (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`, `win32-arm64`) on a single Linux runner because all npm runtime dependencies are pure JS / WASM (`BUNDLING.md:36-41`).
   - **Fix:** Use pure-JS `pg` (without optional `pg-native`) or `postgres` (`postgres.js`) so cross-platform bundling remains 100% pure file-packaging.

---

## 5. Fork & Adapter Architecture: Staying Ultra-Decoupled from Fast Upstream

Because upstream SpannerCG ships frequent releases and PRs (primarily in `src/extraction/`, `src/resolution/`, `src/mcp/`, and `src/installer/`), decoupling is the #1 architectural priority. We evaluated three possible decoupling mechanisms:

### 5.1 Comparison of Decoupling Strategies

| Strategy | Upstream Files Edited | How It Works | Verdict |
|---|---|---|---|
| **Option A: Store-Factory Choke-Point Seam (Recommended)** | **5–6 files (<100 LOC diff total)** | Keep 100% of Postgres code in isolated new files (`src/backends/postgres/*`, `src/setup/postgres.ts`). Add tiny `if (cfg.backend === 'postgres')` dispatches at `SpannerStore.open/create`, `RegistryStore.open/create`, `connection-profile.ts`, `spanner-preflight.ts`, and `codegraph.ts` (`setup`). | **WINNER.** Compile-time TypeScript safety (`GraphStore` + structural type check against `SpannerStore` / `RegistryStore`), native fast SQL, near-zero merge conflicts on `git rebase upstream/main`. |
| **Option B: `@google-cloud/spanner` SDK Shim at `spanner-client.ts`** | **1–2 files** | Inject a fake `SpannerModule` in `loadSpannerModule()` that pretends to be `@google-cloud/spanner` and translates SQL/GQL/`MutationGroup` calls to Postgres on the fly. | **REJECTED.** Forces runtime regex/AST transpilation of Spanner GoogleSQL DDL, `@{optimizer_version=6}`, `SEARCH()`/`SCORE()`, ISO GQL `GRAPH cg_graph MATCH TRAIL`, and 10,000-group `BatchWrite` streams. Fragile: any new upstream SQL query silently breaks at runtime instead of failing `tsc` at compile time. |
| **Option C: External Local gRPC Proxy (`--backend omni`)** | **0 files (no fork)** | Run a local sidecar on `localhost:15000` speaking `google.spanner.v1.Spanner` gRPC protobufs and translating to remote Postgres. | **REJECTED.** `parseOmniEndpoint` (`src/db/connection-profile.ts:166-176`) hard-blocks non-loopback hosts and TLS (`https://`), forcing every engineer laptop and CI runner to run a local gRPC proxy daemon, while still suffering Option B's full GoogleSQL/GQL emulation burden. |

### 5.2 Exact Blueprint for Option A (The <100-LOC Upstream Diff)

By intercepting at the **existing static factory methods** (`SpannerStore.open`, `SpannerStore.create`, `RegistryStore.open`, `RegistryStore.create`) rather than rewriting every call site across `src/index.ts`, `src/portal/`, `src/mcp/`, and `src/db/spanner-push*.ts`, we leave **99.9% of upstream files completely untouched**:

#### Upstream Files Modified (Minimal Surgical Hooks Only)
1. **`src/db/connection-profile.ts` (~35 LOC added)**  
   Extend `SpannerBackendKind` to `'cloud' | 'omni' | 'postgres'`; add `{ readonly backend: 'postgres'; readonly endpoint: string; readonly instance: 'postgres'; readonly project: 'postgres' }` (or `postgresUrl` field) resolved from `SPANNERCG_POSTGRES_URL` / `DATABASE_URL` or `~/.config/spannercg/config.json`.
2. **`src/setup/global-config.ts` (~12 LOC added)**  
   Allow `backend: 'postgres'` and `postgresUrl` (or non-secret host/port/db/user coordinates; password via `PGPASSWORD` / `~/.pgpass` / IAM token / env `SPANNERCG_POSTGRES_URL` so credentials never leak if undesired) in `readGlobalConfig` / `writeGlobalConfig`.
3. **`src/db/spanner-store.ts` (~8 LOC added)**  
   In `SpannerStore.open(opts)` and `SpannerStore.create(opts)`, dispatch `if (opts.backend === 'postgres') return openPostgresGraphStore(opts);`.  
   *Compile-time safety trick:* Declare `export class PostgresGraphStore implements Pick<SpannerStore, PublicMethodNamesOf<SpannerStore>>` so TypeScript **guarantees** every method signature (`GraphStore` + push + hydrate + portal + `gqlNeighborhoodIdsMulti`) stays in lockstep whenever upstream modifies `SpannerStore`!
4. **`src/registry/registry-store.ts` (~8 LOC added)**  
   In `RegistryStore.open(cfg)` and `RegistryStore.create(cfg)`, dispatch `if (cfg.backend === 'postgres') return openPostgresRegistryStore(cfg);` (including the ~70-line `runTransaction` compatibility adapter so `src/registry/job-ledger.ts` requires **zero edits**).
5. **`src/db/spanner-preflight.ts` (~15 LOC added)**  
   Delegate `if (cfg.backend === 'postgres') return preflightPostgres(cfg);` and format Postgres connection error guidance.
6. **`src/bin/codegraph.ts` (~20 LOC added)** & **`package.json` (~4 LOC)**  
   Add `'postgres'` option to `spannercg setup` / `spannercg connect`, copy `schema.*.pg.sql` in `copy-assets`, and add `"pg": "^8.13.0"` to `dependencies`.

#### Isolated New Files Owned 100% by the Fork (Zero Rebase Conflicts Ever)
```text
src/
  backends/
    postgres/
      index.ts                     # Factory exports + compile-time type conformance assertion
      pg-pool.ts                   # Shared process-wide pg.Pool manager, SSL/RDS-IAM support, INT8->Number parser
      pg-ident.ts                  # Strict SQL identifier quoting & schema-name sanitizer (cg-<slug>)
      schema.graph.pg.sql          # Per-repo graph PostgreSQL DDL
      schema.registry.pg.sql       # Shared catalog & job-ledger PostgreSQL DDL
      postgres-graph-store.ts      # GraphStore + bulk UNNEST push + streaming hydrate + 2-hop SQL closure (~950 LOC)
      postgres-registry-store.ts   # RegistryStore + transactional receipt push + JobLedger txn adapter (~500 LOC)
      postgres-preflight.ts        # Connectivity, role/privilege check, actionable error classifier (~120 LOC)
  setup/
    postgres.ts                    # Interactive & headless `spannercg setup --backend postgres` wizard (~250 LOC)
deploy/
  docker-compose.postgres.yml      # 1-command self-hosted Postgres 17 + optional scheduled sync runner
  terraform-aws/                   # Optional AWS Aurora Serverless v2 / RDS + GitHub OIDC + ECS Fargate sync cron
  helm/                            # Optional Kubernetes Helm chart (CronJob sync + ExternalSecrets)
__tests__/
  postgres-parity.test.ts          # Golden-oracle parity test: local SQLite === Postgres remote serving
  postgres-registry-chaos.test.ts  # Port of *-omni.test.ts crash/takeover/fencing suites against Postgres
```

**Total new code estimate:** **~1,900–2,300 LOC** of clean, self-contained TypeScript + SQL (roughly half the size of the Spanner layer, because PostgreSQL eliminates Spanner's 457-line `BatchWrite` byte-budget/subset-retry streaming state machine, Omni gRPC health-check wire framing, `AddSplitPoints` quota backoff, and Omni lazy-drop zombie loops).

### 5.3 Workflow for Tracking Upstream `cloudspannerecosystem/spannercg`

1. **Branch & Merge Topology:**
   - Keep `upstream-main` mirroring `https://github.com/cloudspannerecosystem/spannercg.git` untouched.
   - Maintain the fork's `main` branch via regular merge commits (`git merge upstream/main`) rather than history-rewriting rebases once public users install from the fork, or rebase a clean patch stack if kept private.
2. **Automated Nightly Upstream Sync Check (GitHub Actions):**
   - A scheduled GitHub Action fetches `upstream/main`, merges into a test branch, runs:
     - `npm run build` (`tsc` immediately catches any new method added to `QueryBuilder` -> `GraphStore` or `SpannerStore` / `RegistryStore` via structural `implements` checks!)
     - `npx vitest run` (all unit tests + updated `architecture-guards.test.ts` ensuring only `src/backends/postgres/` imports `pg`)
     - PostgreSQL integration suite against a `postgres:17-alpine` GitHub Actions `services:` container (faster and lighter in CI than upstream's 4-vCPU / 16-GB Spanner Omni container!).
3. **Configuration & Auth Flexibility Across Clouds:**
   - **Self-Hosted / Docker / Kubernetes:** Standard `SPANNERCG_POSTGRES_URL=postgresql://user:pass@host:5432/spannercg?sslmode=require` (or split `PGHOST`/`PGUSER`/`PGDATABASE` + `PGPASSWORD` / `~/.pgpass` so `~/.config/spannercg/config.json` stores coordinates only and never plaintext passwords).
   - **AWS (RDS / Aurora PostgreSQL):** Native support for static credentials via AWS Secrets Manager in CI, **or** dynamic 15-minute IAM auth tokens (`@aws-sdk/rds-signer` optional peer dependency or `aws rds generate-db-auth-token` credential helper callback in `pg.Pool` `password: () => Promise<string>` — `node-postgres` natively supports an `async () => string` password function for dynamic IAM/OIDC token rotation!).

---

## 6. Phased Implementation Plan & Effort Estimate

| Phase | Scope | Estimated Effort | Verification Gate |
|---|---|---|---|
| **Phase 1: Core Data Plane (`PostgresGraphStore` + `PostgresRegistryStore`)** | Implement `pg-pool.ts`, `schema.graph.pg.sql`, `schema.registry.pg.sql`, `postgres-graph-store.ts`, `postgres-registry-store.ts`, and the 4 factory hooks in `spanner-store.ts`, `registry-store.ts`, and `connection-profile.ts`. | **3–5 engineering days** | `spannercg index`, `spannercg sync`, `spannercg sync --no-local-state`, `spannercg repos`, `spannercg drop-repo`, and `spannercg_explore` MCP calls pass end-to-end against Docker `postgres:17`. |
| **Phase 2: Golden-Oracle Parity & Crash/Takeover Verification** | Adapt upstream's `*-omni.test.ts` integration tests (golden-oracle graph dump `SQLite ≡ Remote`, stateless hydration parity, `JobLedger` crash takeover & epoch fencing, `SearchShim` + fallback `tsvector`/`pg_trgm` parity) to run against PostgreSQL in CI. | **2–3 engineering days** | 100% pass rate on deterministic parity + concurrent writer fencing tests; `tsc` structural conformance guard active. |
| **Phase 3: Setup UX, Dashboard & Credential Flows** | Implement `src/setup/postgres.ts` (`spannercg setup --backend postgres` and `spannercg connect`), `postgres-preflight.ts`, portal backend badge (`postgres @ host:5432/db`), and dynamic password-provider hook for AWS RDS IAM / OIDC tokens. | **2 engineering days** | Engineer onboarding (`spannercg connect`) + `spannercg status --dashboard` (including live code search over `file_contents`) verified. |
| **Phase 4: Deployment Templates & Upstream Sync CI** | Add `deploy/docker-compose.postgres.yml`, AWS Aurora/RDS + ECS/GitHub Actions Terraform module (replacing GCP `terraform/`), Kubernetes CronJob manifest, and nightly `upstream-sync` GitHub Action. | **2–3 engineering days** | Turnkey deployment on self-hosted Docker and AWS; automated upstream merge check green. |

**Total estimated MVP-to-Production effort:** **~2–2.5 engineering weeks** for one senior TypeScript/PostgreSQL engineer.

---

## 7. Licensing & Packaging Notes

- **MIT License Compliance (`LICENSE`):** Both `Copyright (c) 2026 Google LLC` and `Copyright (c) 2026 Colby Mchenry` are under the permissive MIT License. Any fork or derived package may freely modify, redistribute, and self-host or commercially deploy the software, provided both copyright notices and the MIT permission notice remain preserved in `LICENSE` and source headers.
- **Branding / Package Naming:** To avoid confusion with Google's official `@google-cloud/spannercg` npm package (and Google Cloud trademarks), a public fork should publish under its own npm scope/name (e.g., `@<org>/spannercg` or `codegraph-pg`) while optionally keeping compatibility with `spannercg.json` (`repoId`, `exclude`, `storeSource`) so repositories remain 100% portable without changing committed repo config files.

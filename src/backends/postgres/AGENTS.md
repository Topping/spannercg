# PostgreSQL Backend Module Rules (`src/backends/postgres/`)

Every file in `src/backends/postgres/` MUST obey these mechanical and SQL invariants. Many are scanned directly by `__tests__/architecture-guards.test.ts` and `__tests__/postgres-architecture-guards.test.ts`.

## 1. Upstream Regex Landmines (Even Inside Comments!)

`__tests__/architecture-guards.test.ts` scans **raw `.ts` source text (including comments)** across all of `src/`:
- **NEVER** write `.endpoint` anywhere in `src/backends/postgres/*.ts` (not even in a comment!). Use `.postgresUrl` or discrete `host`/`port`/`database` fields.
- **NEVER** write the word `emulator`, `9010`, `SPANNER_EMULATOR_HOST`, `host.docker.internal`, or `SPANNERCG_REGISTRY_ENDPOINT` anywhere in `src/**/*.ts` (including comments!).
- **NEVER** import `@google-cloud/spanner`, `../db/spanner-client`, or `../setup/gcloud`.
- **ONLY** `src/backends/postgres/pg-pool.ts` may import `pg` (`node-postgres`). Do not import `pg` directly in other files; import pool/client types and helpers from `./pg-pool`.

## 2. Schema-per-Repo & PgBouncer / AWS RDS Proxy Rules

1. **Single Shared `pg.Pool`, Zero `SET search_path`:**
   - The registry catalog lives in a dedicated schema (default `"codegraph_registry"`), and each repository's `graph_database` (`cg-<slug>`) maps to a PostgreSQL schema inside the same database.
   - **Never** execute session-scoped `SET search_path` (only `SET LOCAL` inside an explicit `BEGIN...COMMIT` block is transaction-safe, and explicit `"<schema>".<table>` qualification is preferred everywhere). This ensures 100% compatibility with **AWS RDS Proxy** and **PgBouncer (`pool_mode = transaction`)**.
2. **Identifier Quoting Choke Point (`pg-ident.ts`):**
   - PostgreSQL cannot bind schema/table identifiers with `$1`. Every schema interpolation in SQL MUST use `quotePgSchema(schemaName)` from `./pg-ident.ts` (validating `/^(?:cg-[a-z0-9-]{1,60}|codegraph[_-]registry(?:_[a-z0-9_]{1,44})?)$/`). Raw `${...}` inside SQL strings is rejected by `postgres-architecture-guards.test.ts`.

## 3. PostgreSQL Data-Type, Bulk-Write, & Ordering Gotchas

1. **Scoped `BIGINT` (`OID 20`) -> JS `number` Parser:**
   - Configure a custom `types` parser on the `pg.Pool` instance (`OID 20 -> (v) => Number(v)`) so `COUNT(*)`, `start_line`, `modified_at`, `indexed_at`, and `writer_epoch` return JS `number`s matching `SpannerStore`. Never mutate global `pg.types` at module top level.
2. **Columnar `UNNEST` Bulk Upserts (65,535 Parameter Limit & Idempotency):**
   - Multi-row `VALUES ($1, $2, ...)` hits PostgreSQL's `uint16` 65,535 parameter wire ceiling at ~2,979 `nodes` rows.
   - Always batch bulk writes via `INSERT INTO ... SELECT * FROM unnest($1::text[], $2::text[], ...) ON CONFLICT (...) DO UPDATE SET ...` and bulk deletes via `DELETE FROM ... WHERE key = ANY($1::text[])`.
   - Every write method (`storeFileBundles`, `insertEdges`, `putFileContents`, `pushFileBundles`) MUST be **100% idempotent on retry** (never bare `INSERT` without `ON CONFLICT`).
3. **Strip Embedded `0x00` NUL Bytes & Clamp Indexed Keys:**
   - PostgreSQL UTF-8 `TEXT` rejects `\u0000` (`SQLSTATE 22021`). Sanitize text fields through `stripNullBytes(s)` before binding.
   - PostgreSQL B-tree index entries cap at `2,704` bytes. Clamp indexed identifier columns (`clampIndexedString(s, 2000)`), or index `left(qualified_name, 600) COLLATE "C"` (`<= 2,400` UTF-8 bytes even for 4-byte codepoints) when preserving up to 4,000 bytes in `nodes.qualified_name`.
4. **Canonical Edge Adjacency Order (`compareEdgesCanonical`):**
   - Every per-node edge query (`getOutgoingEdges`, `getIncomingEdges`, `getEdgesForNodes`) MUST sort numerically by `(kind, other_endpoint, line_key, col_key)` where absent `line`/`col` are stored as `-1` (`line_key`, `col_key`). Graph traversal deduplicates parallel edges by "first edge wins" — wrong ordering causes silent MCP output drift.

## 4. AWS RDS Readiness & Security Rules

- **Non-Superuser Safe:** Never assume `SUPERUSER` or `CREATEDB`. Wrap `CREATE EXTENSION IF NOT EXISTS pg_trgm` in an advisory `try/catch` (needed only for `SPANNERCG_NO_SEARCH_SHIM=1` substring fallback; primary search uses `SearchShim` `node:sqlite` FTS5).
- **TLS & Dynamic IAM Passwords (`pg` `connectionString` Clobber Gotcha!):** Support `sslmode` (`disable`, `prefer`, `require`, `verify-ca`, `verify-full`) + `PGSSLROOTCERT`, and support `SPANNERCG_POSTGRES_PASSWORD_CMD` via `pg.Pool`'s async `password: () => Promise<string>` callback so AWS RDS 15-minute IAM tokens rotate without process restarts. **IMPORTANT:** Never pass `connectionString` alongside `password` or `ssl` overrides in `new Pool(cfg)` — `pg`'s `ConnectionParameters` runs `Object.assign({}, config, parse(config.connectionString))`, which overwrites `config.password` with `undefined` and `config.ssl` with string params! Always decompose the URL into `{ host, port, database, user }` first, then set `password` and `ssl`.
- **Credential Redaction:** Always pass connection strings/errors through `redactPostgresUrl()` before logging, throwing user-facing errors, or rendering portal status.

## 5. Compile-Time Upstream Drift Detection

- Keep `src/backends/postgres/type-conformance.ts` updated so `PostgresGraphStore` satisfies `PublicSurface<SpannerStore>` and `PostgresRegistryStore` satisfies `PublicSurface<RegistryStore>`. If upstream adds a method to `SpannerStore` or `RegistryStore`, `npm run build` must fail at `tsc` until implemented here.

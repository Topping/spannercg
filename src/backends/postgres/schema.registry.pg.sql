-- SpannerCG PostgreSQL Shared Catalog & Job Ledger Schema (PostgreSQL 18-19+)
--
-- Schema-qualified translation of src/registry/schema.registry.sql:
--   * Every object is explicitly qualified with __PG_SCHEMA__, replaced strictly
--     via quotePgSchema(toPgRegistrySchema(registryDatabase)) so execution never
--     mutates session search_path (PgBouncer / AWS RDS Proxy safe).
--   * All key, sorted, and indexed TEXT columns declare `COLLATE "C"` so B-tree
--     ordering and prefix comparisons remain deterministic across locales.
--   * Spanner INTERLEAVE IN PARENT tables map 1:1 to FOREIGN KEY ... ON DELETE
--     CASCADE (`registry_files`, `symbol_defs`, `symbol_refs`, and `index_jobs`
--     cascade from `repos`; `job_planned_files` and `job_events` cascade from
--     `index_jobs`). Note that `symbol_defs` and `symbol_refs` reference `repos`
--     (matching Spanner) so receipt-last `pushFileBundles` writes can flush
--     symbol rows before stamping `registry_files`.
--   * Spanner STORING indexes map to PostgreSQL covering `INCLUDE (...)` indexes.
--   * Spanner 90-day ROW DELETION POLICY on `index_jobs` is enforced via
--     idx_index_jobs_repo_created + opportunistic cleanup in PostgresJobLedger.claim().

CREATE SCHEMA IF NOT EXISTS __PG_SCHEMA__;

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.repos (
  repo_id TEXT COLLATE "C" NOT NULL PRIMARY KEY,
  git_remote TEXT,
  default_branch TEXT COLLATE "C",
  graph_database TEXT COLLATE "C" NOT NULL,
  languages TEXT[],
  head_sha TEXT COLLATE "C",
  extractor_version TEXT COLLATE "C",
  artifact_policy TEXT COLLATE "C" NOT NULL DEFAULT 'optional',
  writer_epoch BIGINT NOT NULL,
  active_job_id TEXT COLLATE "C",
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.registry_files (
  repo_id TEXT COLLATE "C" NOT NULL
    REFERENCES __PG_SCHEMA__.repos (repo_id) ON DELETE CASCADE,
  file_path TEXT COLLATE "C" NOT NULL,
  fingerprint TEXT COLLATE "C" NOT NULL,
  PRIMARY KEY (repo_id, file_path)
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.symbol_defs (
  repo_id TEXT COLLATE "C" NOT NULL
    REFERENCES __PG_SCHEMA__.repos (repo_id) ON DELETE CASCADE,
  file_path TEXT COLLATE "C" NOT NULL,
  symbol_hash BYTEA NOT NULL,
  symbol_norm TEXT COLLATE "C" NOT NULL,
  symbol_full TEXT COLLATE "C" NOT NULL,
  node_id TEXT COLLATE "C" NOT NULL,
  kind TEXT COLLATE "C",
  PRIMARY KEY (repo_id, file_path, symbol_hash)
);

CREATE INDEX IF NOT EXISTS defs_by_symbol
  ON __PG_SCHEMA__.symbol_defs (symbol_hash)
  INCLUDE (symbol_norm, node_id, kind);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.symbol_refs (
  repo_id TEXT COLLATE "C" NOT NULL
    REFERENCES __PG_SCHEMA__.repos (repo_id) ON DELETE CASCADE,
  file_path TEXT COLLATE "C" NOT NULL,
  symbol_hash BYTEA NOT NULL,
  edge_kind TEXT COLLATE "C" NOT NULL,
  symbol_norm TEXT COLLATE "C" NOT NULL,
  version_ref TEXT COLLATE "C",
  node_id TEXT COLLATE "C" NOT NULL,
  occ_count BIGINT NOT NULL,
  first_line BIGINT,
  PRIMARY KEY (repo_id, file_path, symbol_hash, edge_kind)
);

CREATE INDEX IF NOT EXISTS refs_by_symbol
  ON __PG_SCHEMA__.symbol_refs (symbol_hash)
  INCLUDE (symbol_norm, node_id, occ_count, first_line);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.index_jobs (
  repo_id TEXT COLLATE "C" NOT NULL
    REFERENCES __PG_SCHEMA__.repos (repo_id) ON DELETE CASCADE,
  job_id TEXT COLLATE "C" NOT NULL,
  epoch BIGINT NOT NULL,
  kind TEXT COLLATE "C" NOT NULL,
  target_sha TEXT COLLATE "C" NOT NULL,
  corpus_hash TEXT COLLATE "C",
  state TEXT COLLATE "C" NOT NULL,
  stage_detail TEXT,
  artifact_uri TEXT,
  error_stage TEXT COLLATE "C",
  error_message TEXT,
  log_uri TEXT,
  worker TEXT COLLATE "C",
  heartbeat_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ,
  PRIMARY KEY (repo_id, job_id)
);

CREATE INDEX IF NOT EXISTS idx_index_jobs_repo_created
  ON __PG_SCHEMA__.index_jobs (repo_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_repos_updated_at
  ON __PG_SCHEMA__.repos (updated_at DESC);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.job_planned_files (
  repo_id TEXT COLLATE "C" NOT NULL,
  job_id TEXT COLLATE "C" NOT NULL,
  seq BIGINT NOT NULL,
  file_path TEXT COLLATE "C" NOT NULL,
  PRIMARY KEY (repo_id, job_id, seq),
  FOREIGN KEY (repo_id, job_id)
    REFERENCES __PG_SCHEMA__.index_jobs (repo_id, job_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.job_events (
  repo_id TEXT COLLATE "C" NOT NULL,
  job_id TEXT COLLATE "C" NOT NULL,
  seq BIGINT NOT NULL,
  at_time TIMESTAMPTZ NOT NULL DEFAULT now(),
  from_state TEXT COLLATE "C",
  to_state TEXT COLLATE "C" NOT NULL,
  detail TEXT,
  PRIMARY KEY (repo_id, job_id, seq),
  FOREIGN KEY (repo_id, job_id)
    REFERENCES __PG_SCHEMA__.index_jobs (repo_id, job_id) ON DELETE CASCADE
);

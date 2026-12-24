-- SpannerCG PostgreSQL Per-Repo Graph Schema (PostgreSQL 18-19+)
-- Version 1
--
-- Schema-per-repo translation of src/db/schema.spanner.sql:
--   * Every object is explicitly qualified with __PG_SCHEMA__, replaced strictly
--     via quotePgSchema(schemaName) so execution never relies on SET search_path
--     (PgBouncer / AWS RDS Proxy transaction-mode safe).
--   * Parent-child Spanner INTERLEAVE tables map to standard FOREIGN KEY ...
--     ON DELETE CASCADE constraints (`file_contents -> files`, `edges.id -> nodes`).
--   * `edges.target` deliberately omits an enforced FK (matching Spanner's
--     `NOT ENFORCED` constraint) so multi-process sharded slab pushes can write
--     independent file bundles in parallel without target-ordering deadlocks.
--   * `idx_nodes_qualified_name` indexes `left(qualified_name, 2000)` to stay
--     safely beneath PostgreSQL's 2,704-byte B-tree entry ceiling while keeping
--     up to 4,000 bytes in `nodes.qualified_name`.
--   * `nodes.search_tsv` + `idx_nodes_search_tsv` (GIN) serve server-side
--     full-text fallback when `SPANNERCG_NO_SEARCH_SHIM=1`.

CREATE SCHEMA IF NOT EXISTS __PG_SCHEMA__;

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.schema_versions (
  version BIGINT NOT NULL PRIMARY KEY,
  applied_at BIGINT NOT NULL,
  description TEXT
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.files (
  path TEXT NOT NULL PRIMARY KEY,
  content_hash TEXT NOT NULL,
  scip_doc_hash TEXT,
  extractor_version TEXT,
  language TEXT NOT NULL,
  size BIGINT NOT NULL,
  modified_at BIGINT NOT NULL,
  indexed_at BIGINT NOT NULL,
  node_count BIGINT,
  errors TEXT
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.file_contents (
  path TEXT NOT NULL PRIMARY KEY
    REFERENCES __PG_SCHEMA__.files (path) ON DELETE CASCADE,
  content TEXT,
  content_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.nodes (
  id TEXT NOT NULL PRIMARY KEY,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  name_lower TEXT GENERATED ALWAYS AS (lower(name)) STORED,
  qualified_name TEXT NOT NULL,
  file_path TEXT NOT NULL,
  language TEXT NOT NULL,
  start_line BIGINT NOT NULL,
  end_line BIGINT NOT NULL,
  start_column BIGINT NOT NULL,
  end_column BIGINT NOT NULL,
  docstring TEXT,
  signature TEXT,
  visibility TEXT,
  is_exported BOOLEAN,
  is_async BOOLEAN,
  is_static BOOLEAN,
  is_abstract BOOLEAN,
  decorators TEXT,
  type_parameters TEXT,
  return_type TEXT,
  file_seq BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  search_tsv TSVECTOR GENERATED ALWAYS AS (
    setweight(to_tsvector('simple', coalesce(name, '')), 'A') ||
    setweight(to_tsvector('simple', coalesce(replace(qualified_name, '::', ' '), '')), 'B') ||
    setweight(to_tsvector('simple', coalesce(signature, '')), 'C') ||
    setweight(to_tsvector('simple', coalesce(docstring, '')), 'D')
  ) STORED
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.edges (
  id TEXT NOT NULL
    REFERENCES __PG_SCHEMA__.nodes (id) ON DELETE CASCADE,
  target TEXT NOT NULL,
  kind TEXT NOT NULL,
  line_key BIGINT NOT NULL,
  col_key BIGINT NOT NULL,
  line BIGINT,
  col BIGINT,
  provenance TEXT,
  metadata TEXT,
  source_file_path TEXT NOT NULL,
  PRIMARY KEY (id, target, kind, line_key, col_key)
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.unresolved_refs (
  ref_id TEXT NOT NULL PRIMARY KEY,
  seq BIGINT NOT NULL,
  from_node_id TEXT NOT NULL,
  reference_name TEXT NOT NULL,
  reference_kind TEXT NOT NULL,
  line BIGINT NOT NULL,
  col BIGINT NOT NULL,
  candidates TEXT,
  file_path TEXT NOT NULL,
  language TEXT NOT NULL,
  status TEXT NOT NULL,
  name_tail TEXT NOT NULL,
  failed_tail TEXT GENERATED ALWAYS AS (
    CASE WHEN status = 'failed' THEN name_tail ELSE NULL END
  ) STORED
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.name_segment_vocab (
  segment TEXT NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY (segment, name)
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.project_metadata (
  key TEXT NOT NULL PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_name
  ON __PG_SCHEMA__.nodes (name);

CREATE INDEX IF NOT EXISTS idx_nodes_qualified_name
  ON __PG_SCHEMA__.nodes (left(qualified_name, 2000));

CREATE INDEX IF NOT EXISTS idx_nodes_file_line
  ON __PG_SCHEMA__.nodes (file_path, start_line);

CREATE INDEX IF NOT EXISTS idx_nodes_lower_name
  ON __PG_SCHEMA__.nodes (name_lower);

CREATE INDEX IF NOT EXISTS idx_nodes_search_tsv
  ON __PG_SCHEMA__.nodes USING GIN (search_tsv);

CREATE INDEX IF NOT EXISTS idx_edges_target_kind
  ON __PG_SCHEMA__.edges (target, kind);

CREATE INDEX IF NOT EXISTS idx_unresolved_file_path
  ON __PG_SCHEMA__.unresolved_refs (file_path);

CREATE INDEX IF NOT EXISTS idx_unresolved_failed_tail
  ON __PG_SCHEMA__.unresolved_refs (name_tail)
  WHERE status = 'failed';

-- SpannerCG PostgreSQL Per-Repo Graph Schema (PostgreSQL 18-19+)
-- Version 1
--
-- Schema-per-repo translation of src/db/schema.spanner.sql:
--   * Every object is explicitly qualified with __PG_SCHEMA__, replaced strictly
--     via quotePgSchema(schemaName) so execution never relies on SET search_path
--     (PgBouncer / AWS RDS Proxy transaction-mode safe).
--   * All key, sorted, indexed, and lowered TEXT columns declare `COLLATE "C"` so
--     primary/secondary B-tree ordering, prefix LIKE scans, and canonical edge
--     sorting (`compareEdgesCanonical`, e.g. 'type:' < 'type_alias:') use exact
--     UTF-8 codepoint byte order regardless of the database's default locale.
--   * Parent-child Spanner INTERLEAVE tables map to standard FOREIGN KEY ...
--     ON DELETE CASCADE constraints (`file_contents -> files`, `edges.id -> nodes`).
--   * `edges.target` deliberately omits an enforced FK (matching Spanner's
--     `NOT ENFORCED` constraint) so multi-process sharded slab pushes can write
--     independent file bundles in parallel without target-ordering deadlocks.
--   * `idx_nodes_qualified_name` indexes `left(qualified_name, 600) COLLATE "C"`
--     (<= 2,400 UTF-8 bytes even for incompressible 4-byte codepoints) to stay
--     safely beneath PostgreSQL's 2,704-byte B-tree entry ceiling while keeping
--     up to 4,000 bytes in `nodes.qualified_name`.
--   * `nodes.search_tsv` bounds inputs with `left(...)` so pathological multi-MB
--     docstrings/signatures can never exceed PostgreSQL's 1 MiB `tsvector` limit.

CREATE SCHEMA IF NOT EXISTS __PG_SCHEMA__;

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.schema_versions (
  version BIGINT NOT NULL PRIMARY KEY,
  applied_at BIGINT NOT NULL,
  description TEXT
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.files (
  path TEXT COLLATE "C" NOT NULL PRIMARY KEY,
  content_hash TEXT COLLATE "C" NOT NULL,
  scip_doc_hash TEXT COLLATE "C",
  extractor_version TEXT COLLATE "C",
  language TEXT COLLATE "C" NOT NULL,
  size BIGINT NOT NULL,
  modified_at BIGINT NOT NULL,
  indexed_at BIGINT NOT NULL,
  node_count BIGINT,
  errors TEXT
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.file_contents (
  path TEXT COLLATE "C" NOT NULL PRIMARY KEY
    REFERENCES __PG_SCHEMA__.files (path) ON DELETE CASCADE,
  content TEXT,
  content_hash TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.nodes (
  id TEXT COLLATE "C" NOT NULL PRIMARY KEY,
  kind TEXT COLLATE "C" NOT NULL,
  name TEXT COLLATE "C" NOT NULL,
  name_lower TEXT COLLATE "C" GENERATED ALWAYS AS (lower(name)) STORED,
  qualified_name TEXT COLLATE "C" NOT NULL,
  file_path TEXT COLLATE "C" NOT NULL,
  language TEXT COLLATE "C" NOT NULL,
  start_line BIGINT NOT NULL,
  end_line BIGINT NOT NULL,
  start_column BIGINT NOT NULL,
  end_column BIGINT NOT NULL,
  docstring TEXT,
  signature TEXT,
  visibility TEXT COLLATE "C",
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
    setweight(to_tsvector('simple', left(coalesce(name, ''), 2000)), 'A') ||
    setweight(to_tsvector('simple', left(coalesce(replace(qualified_name, '::', ' '), ''), 4000)), 'B') ||
    setweight(to_tsvector('simple', left(coalesce(signature, ''), 16384)), 'C') ||
    setweight(to_tsvector('simple', left(coalesce(docstring, ''), 32768)), 'D')
  ) STORED
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.edges (
  id TEXT COLLATE "C" NOT NULL
    REFERENCES __PG_SCHEMA__.nodes (id) ON DELETE CASCADE,
  target TEXT COLLATE "C" NOT NULL,
  kind TEXT COLLATE "C" NOT NULL,
  line_key BIGINT NOT NULL,
  col_key BIGINT NOT NULL,
  line BIGINT,
  col BIGINT,
  provenance TEXT COLLATE "C",
  metadata TEXT,
  source_file_path TEXT COLLATE "C" NOT NULL,
  PRIMARY KEY (id, target, kind, line_key, col_key)
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.unresolved_refs (
  ref_id TEXT COLLATE "C" NOT NULL PRIMARY KEY,
  seq BIGINT NOT NULL,
  from_node_id TEXT COLLATE "C" NOT NULL,
  reference_name TEXT COLLATE "C" NOT NULL,
  reference_kind TEXT COLLATE "C" NOT NULL,
  line BIGINT NOT NULL,
  col BIGINT NOT NULL,
  candidates TEXT,
  file_path TEXT COLLATE "C" NOT NULL,
  language TEXT COLLATE "C" NOT NULL,
  status TEXT COLLATE "C" NOT NULL,
  name_tail TEXT COLLATE "C" NOT NULL,
  failed_tail TEXT COLLATE "C" GENERATED ALWAYS AS (
    CASE WHEN status = 'failed' THEN name_tail ELSE NULL END
  ) STORED
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.name_segment_vocab (
  segment TEXT COLLATE "C" NOT NULL,
  name TEXT COLLATE "C" NOT NULL,
  PRIMARY KEY (segment, name)
);

CREATE TABLE IF NOT EXISTS __PG_SCHEMA__.project_metadata (
  key TEXT COLLATE "C" NOT NULL PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_name
  ON __PG_SCHEMA__.nodes (name);

CREATE INDEX IF NOT EXISTS idx_nodes_qualified_name
  ON __PG_SCHEMA__.nodes ((left(qualified_name, 600) COLLATE "C"));

CREATE INDEX IF NOT EXISTS idx_nodes_file_line
  ON __PG_SCHEMA__.nodes (file_path, start_line);

CREATE INDEX IF NOT EXISTS idx_nodes_lower_name
  ON __PG_SCHEMA__.nodes (name_lower);

CREATE INDEX IF NOT EXISTS idx_nodes_search_tsv
  ON __PG_SCHEMA__.nodes USING GIN (search_tsv);

-- Note: When optional built-in `pg_trgm` is available, `PostgresGraphStore`
-- also creates `idx_nodes_name_trgm ON __PG_SCHEMA__.nodes USING GIN (name_lower gin_trgm_ops)`
-- and `idx_nodes_qname_trgm ON __PG_SCHEMA__.nodes USING GIN (lower(qualified_name) gin_trgm_ops)`
-- inside a SAVEPOINT so `name_lower LIKE ... ESCAPE '\' OR lower(qualified_name) LIKE ... ESCAPE '\'`
-- substring fallback queries run via GIN trigram bitmap scans without failing on non-superuser RDS.

CREATE INDEX IF NOT EXISTS idx_edges_target_kind
  ON __PG_SCHEMA__.edges (target, kind);

CREATE INDEX IF NOT EXISTS idx_unresolved_file_path
  ON __PG_SCHEMA__.unresolved_refs (file_path);

CREATE INDEX IF NOT EXISTS idx_unresolved_failed_tail
  ON __PG_SCHEMA__.unresolved_refs (name_tail)
  WHERE status = 'failed';

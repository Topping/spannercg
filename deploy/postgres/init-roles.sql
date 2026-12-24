-- SpannerCG Self-Hosted PostgreSQL 18-19+ Least-Privilege Role Bootstrap
-- (`deploy/postgres/init-roles.sql`)
--
-- Executed automatically on initial volume creation by `docker-compose.postgres.yml`
-- (`/docker-entrypoint-initdb.d/10-init-roles.sql`), or manually by an administrator
-- against an existing PostgreSQL 18+ database:
--
--   SPANNERCG_WRITER_PASSWORD='...' \
--   SPANNERCG_READER_PASSWORD='...' \
--   psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d spannercg \
--     -f deploy/postgres/init-roles.sql
--
-- What this script provisions (`REQ-AWS-01`, `REQ-PAR-01`, `REQ-PAR-02`):
--   1. Hardens `public` schema (`REVOKE CREATE ON SCHEMA public FROM PUBLIC`) so
--      all SpannerCG tables live strictly in `"codegraph_registry"` and per-repo
--      `"cg-<slug>"` schemas.
--   2. Enables optional built-in `pg_trgm` (used only when `SPANNERCG_NO_SEARCH_SHIM=1`;
--      primary full-text search uses client-side `SearchShim` `node:sqlite` FTS5).
--   3. Creates non-superuser, non-CREATEDB, non-CREATEROLE writer role
--      `spannercg_writer` (`CONNECT, CREATE, TEMPORARY` on the target database).
--   4. Creates non-superuser, SELECT-only engineer role `spannercg_reader`
--      (`CONNECT` on database + automatic `USAGE` on schemas and `SELECT` on tables
--      created by `spannercg_writer` via `ALTER DEFAULT PRIVILEGES`).
--   5. When `PGBOUNCER_AUTH_PASSWORD` is set, creates helper role
--      `spannercg_pgbouncer` and `SECURITY DEFINER` function
--      `pgbouncer.get_auth(TEXT)` exposing SCRAM-SHA-256 verifiers exclusively
--      for non-superuser login roles.

\set ON_ERROR_STOP on

\getenv writer_password SPANNERCG_WRITER_PASSWORD
\getenv reader_password SPANNERCG_READER_PASSWORD
\getenv pgbouncer_password PGBOUNCER_AUTH_PASSWORD

\if :{?writer_password}
\else
  \set writer_password ''
\endif

\if :{?reader_password}
\else
  \set reader_password ''
\endif

\if :{?pgbouncer_password}
\else
  \set pgbouncer_password ''
\endif

BEGIN;

SET LOCAL password_encryption = 'scram-sha-256';

-- Bind psql env vars into transaction-local GUCs silently (`set_config` returns
-- the new value, so project `IS NOT NULL` AND discard output to `/dev/null` so
-- plaintext passwords are NEVER echoed to container or terminal logs).
SELECT
  pg_catalog.set_config('spannercg.writer_pw', :'writer_password', true) IS NOT NULL AS writer_cfg,
  pg_catalog.set_config('spannercg.reader_pw', :'reader_password', true) IS NOT NULL AS reader_cfg,
  pg_catalog.set_config('spannercg.pgbouncer_pw', :'pgbouncer_password', true) IS NOT NULL AS pgb_cfg
\g /dev/null

-- 1. Harden default public schema & install optional built-in pg_trgm extension.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 2. Provision non-superuser writer & reader roles and database-level grants.
DO $bootstrap$
DECLARE
  v_db TEXT := pg_catalog.current_database();
  v_writer_pw TEXT := pg_catalog.current_setting('spannercg.writer_pw', true);
  v_reader_pw TEXT := pg_catalog.current_setting('spannercg.reader_pw', true);
  v_pgb_pw TEXT := pg_catalog.current_setting('spannercg.pgbouncer_pw', true);
  v_schema RECORD;
BEGIN
  IF pg_catalog.current_setting('server_version_num')::integer < 180000 THEN
    RAISE EXCEPTION 'SpannerCG requires PostgreSQL 18 or newer (server reported %)',
      pg_catalog.current_setting('server_version');
  END IF;

  IF coalesce(v_writer_pw, '') = '' THEN
    RAISE EXCEPTION 'SPANNERCG_WRITER_PASSWORD environment variable must be set and non-empty';
  END IF;

  IF coalesce(v_reader_pw, '') = '' THEN
    RAISE EXCEPTION 'SPANNERCG_READER_PASSWORD environment variable must be set and non-empty';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'spannercg_writer') THEN
    EXECUTE pg_catalog.format(
      'CREATE ROLE spannercg_writer WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION',
      v_writer_pw
    );
  ELSE
    EXECUTE pg_catalog.format(
      'ALTER ROLE spannercg_writer WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION',
      v_writer_pw
    );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'spannercg_reader') THEN
    EXECUTE pg_catalog.format(
      'CREATE ROLE spannercg_reader WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION',
      v_reader_pw
    );
  ELSE
    EXECUTE pg_catalog.format(
      'ALTER ROLE spannercg_reader WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION',
      v_reader_pw
    );
  END IF;

  EXECUTE pg_catalog.format('REVOKE ALL ON DATABASE %I FROM PUBLIC', v_db);
  EXECUTE pg_catalog.format(
    'GRANT CONNECT, CREATE, TEMPORARY ON DATABASE %I TO spannercg_writer',
    v_db
  );
  EXECUTE pg_catalog.format(
    'GRANT CONNECT ON DATABASE %I TO spannercg_reader',
    v_db
  );

  -- Automatic read-only access for spannercg_reader on all future schemas (`cg-<slug>`,
  -- `codegraph_registry*`) and tables created by `spannercg_writer`.
  -- Temporarily ensure membership so non-superuser administrators (PG 16-19+) can
  -- execute `ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer`.
  EXECUTE pg_catalog.format('GRANT spannercg_writer TO %I', current_user);
  EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer GRANT USAGE ON SCHEMAS TO spannercg_reader';
  EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer GRANT SELECT ON TABLES TO spannercg_reader';

  -- Pre-create the default catalog schema owned by spannercg_writer and backfill
  -- read-only grants across any existing SpannerCG catalog or repo graph schemas.
  EXECUTE 'CREATE SCHEMA IF NOT EXISTS codegraph_registry AUTHORIZATION spannercg_writer';

  FOR v_schema IN
    SELECT nspname
    FROM pg_catalog.pg_namespace
    WHERE nspname ~ '^(?:cg-[a-z0-9-]{1,60}|codegraph_registry(?:_[a-z0-9_]{1,44})?)$'
  LOOP
    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO spannercg_reader', v_schema.nspname);
    EXECUTE pg_catalog.format(
      'GRANT SELECT ON ALL TABLES IN SCHEMA %I TO spannercg_reader',
      v_schema.nspname
    );
  END LOOP;

  -- 3. Optional PgBouncer SCRAM-SHA-256 auth_query role & SECURITY DEFINER lookup.
  IF coalesce(v_pgb_pw, '') <> '' THEN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'spannercg_pgbouncer') THEN
      EXECUTE pg_catalog.format(
        'CREATE ROLE spannercg_pgbouncer WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION',
        v_pgb_pw
      );
    ELSE
      EXECUTE pg_catalog.format(
        'ALTER ROLE spannercg_pgbouncer WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION',
        v_pgb_pw
      );
    END IF;
    EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO spannercg_pgbouncer', v_db);
  END IF;
END
$bootstrap$;

CREATE SCHEMA IF NOT EXISTS pgbouncer;
REVOKE ALL ON SCHEMA pgbouncer FROM PUBLIC;

CREATE OR REPLACE FUNCTION pgbouncer.get_auth(p_usename TEXT)
RETURNS TABLE (usename NAME, passwd TEXT)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT s.usename, s.passwd
  FROM pg_catalog.pg_shadow AS s
  JOIN pg_catalog.pg_roles AS r ON r.rolname = s.usename
  WHERE s.usename = p_usename
    AND NOT r.rolsuper
    AND r.rolcanlogin;
$$;

REVOKE ALL ON FUNCTION pgbouncer.get_auth(TEXT) FROM PUBLIC;

DO $pgb_grant$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'spannercg_pgbouncer') THEN
    GRANT USAGE ON SCHEMA pgbouncer TO spannercg_pgbouncer;
    GRANT EXECUTE ON FUNCTION pgbouncer.get_auth(TEXT) TO spannercg_pgbouncer;
  END IF;
END
$pgb_grant$;

-- Clear transient transaction-local password GUCs silently before commit.
SELECT
  pg_catalog.set_config('spannercg.writer_pw', '', true) IS NOT NULL AS writer_cleared,
  pg_catalog.set_config('spannercg.reader_pw', '', true) IS NOT NULL AS reader_cleared,
  pg_catalog.set_config('spannercg.pgbouncer_pw', '', true) IS NOT NULL AS pgb_cleared
\g /dev/null

COMMIT;

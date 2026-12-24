-- SpannerCG AWS RDS for PostgreSQL 18+ / Aurora PostgreSQL Least-Privilege Bootstrap
-- (`deploy/aws-rds/bootstrap.sql`)
--
-- Run ONCE as the RDS master user (`postgres`, member of `rds_superuser`) with
-- TLS verification enabled (`sslmode=verify-full`).
--
-- Supports BOTH AWS RDS authentication topologies (`REQ-AWS-01..03`):
--
--   Topology A — Direct to AWS RDS / Aurora (15-min IAM DB auth, default):
--     Leave `SPANNERCG_WRITER_PASSWORD` and `SPANNERCG_READER_PASSWORD` unset.
--     Creates passwordless `spannercg_writer` and `spannercg_reader` roles with
--     `GRANT rds_iam` so clients authenticate directly with 15-minute
--     `aws rds generate-db-auth-token` tokens.
--
--     export PGSSLROOTCERT="$HOME/.config/spannercg/rds-global-bundle.pem"
--     psql "postgresql://postgres@<rds-endpoint>:5432/postgres?sslmode=verify-full" \
--       -v ON_ERROR_STOP=1 -f deploy/aws-rds/bootstrap.sql
--
--   Topology B — Fronted by AWS RDS Proxy (`enable_rds_proxy = true` in `rds-reference.tf`):
--     On AWS RDS PostgreSQL, granting `rds_iam` to a role disables SCRAM password
--     login for that role — whereas AWS RDS Proxy authenticates its backend pool
--     to RDS using SCRAM credentials stored in AWS Secrets Manager (`auth_scheme = "SECRETS"`)
--     while enforcing 15-minute IAM token auth (`iam_auth = "REQUIRED"`) on all
--     client connections. Pass `SPANNERCG_WRITER_PASSWORD` and `SPANNERCG_READER_PASSWORD`
--     matching the Secrets Manager secrets so backend SCRAM login is enabled and
--     `rds_iam` is NOT attached to those backend roles:
--
--     export PGSSLROOTCERT="$HOME/.config/spannercg/rds-global-bundle.pem"
--     SPANNERCG_WRITER_PASSWORD='...' \
--     SPANNERCG_READER_PASSWORD='...' \
--     psql "postgresql://postgres@<rds-endpoint>:5432/postgres?sslmode=verify-full" \
--       -v ON_ERROR_STOP=1 -f deploy/aws-rds/bootstrap.sql

\set ON_ERROR_STOP on

\getenv writer_password SPANNERCG_WRITER_PASSWORD
\getenv reader_password SPANNERCG_READER_PASSWORD

\if :{?writer_password}
\else
  \set writer_password ''
\endif

\if :{?reader_password}
\else
  \set reader_password ''
\endif

-- Step 1: Create `spannercg` database idempotently (`CREATE DATABASE` cannot run inside a transaction).
SELECT 'CREATE DATABASE spannercg ENCODING ''UTF8'''
WHERE NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_database WHERE datname = 'spannercg'
)\gexec

\connect spannercg

BEGIN;

SET LOCAL password_encryption = 'scram-sha-256';

-- Bind optional RDS Proxy Secrets Manager passwords silently (`IS NOT NULL` +
-- `\g /dev/null` guarantees plaintext secrets are never echoed to stdout/logs).
SELECT
  pg_catalog.set_config('spannercg.writer_pw', :'writer_password', true) IS NOT NULL AS writer_cfg,
  pg_catalog.set_config('spannercg.reader_pw', :'reader_password', true) IS NOT NULL AS reader_cfg
\g /dev/null

-- Step 2: Harden `public` schema & install optional built-in `pg_trgm`.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Step 3: Provision non-superuser writer and reader roles (Direct-RDS `rds_iam` OR RDS-Proxy `SECRETS`).
DO $rds_bootstrap$
DECLARE
  v_db TEXT := pg_catalog.current_database();
  v_writer_pw TEXT := coalesce(pg_catalog.current_setting('spannercg.writer_pw', true), '');
  v_reader_pw TEXT := coalesce(pg_catalog.current_setting('spannercg.reader_pw', true), '');
  v_has_writer_pw BOOLEAN := (v_writer_pw <> '');
  v_has_reader_pw BOOLEAN := (v_reader_pw <> '');
  v_schema RECORD;
BEGIN
  IF pg_catalog.current_setting('server_version_num')::integer < 180000 THEN
    RAISE EXCEPTION 'SpannerCG requires AWS RDS / Aurora PostgreSQL 18 or newer (server reported %)',
      pg_catalog.current_setting('server_version');
  END IF;

  IF v_has_writer_pw <> v_has_reader_pw THEN
    RAISE EXCEPTION 'Set BOTH SPANNERCG_WRITER_PASSWORD and SPANNERCG_READER_PASSWORD (for AWS RDS Proxy SECRETS backend auth) or leave BOTH unset (for direct RDS rds_iam auth).';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'spannercg_writer') THEN
    CREATE ROLE spannercg_writer WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
  ELSE
    ALTER ROLE spannercg_writer WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'spannercg_reader') THEN
    CREATE ROLE spannercg_reader WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
  ELSE
    ALTER ROLE spannercg_reader WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
  END IF;

  IF v_has_writer_pw THEN
    -- Topology B (AWS RDS Proxy `auth_scheme = "SECRETS"`):
    -- RDS Proxy authenticates its backend pool via SCRAM-SHA-256 Secrets Manager
    -- credentials while enforcing `iam_auth = "REQUIRED"` on client connections.
    -- Ensure `rds_iam` is NOT granted because `rds_iam` disables password auth on RDS PG.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'rds_iam') THEN
      REVOKE rds_iam FROM spannercg_writer, spannercg_reader;
    END IF;
    EXECUTE pg_catalog.format('ALTER ROLE spannercg_writer WITH PASSWORD %L', v_writer_pw);
    EXECUTE pg_catalog.format('ALTER ROLE spannercg_reader WITH PASSWORD %L', v_reader_pw);
  ELSE
    -- Topology A (Direct AWS RDS / Aurora `rds_iam` token auth):
    ALTER ROLE spannercg_writer WITH PASSWORD NULL;
    ALTER ROLE spannercg_reader WITH PASSWORD NULL;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'rds_iam') THEN
      GRANT rds_iam TO spannercg_writer;
      GRANT rds_iam TO spannercg_reader;
    ELSE
      RAISE EXCEPTION 'Role "rds_iam" was not found. Run this script on AWS RDS / Aurora PostgreSQL (or provide SPANNERCG_WRITER_PASSWORD and SPANNERCG_READER_PASSWORD; for self-hosted Postgres use deploy/postgres/init-roles.sql).';
    END IF;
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

  -- On AWS RDS PostgreSQL 16-19+, `postgres` (`rds_superuser`) is not a true
  -- PostgreSQL SUPERUSER and must hold membership in `spannercg_writer` to set
  -- `ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer`.
  EXECUTE pg_catalog.format('GRANT spannercg_writer TO %I', current_user);

  EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer GRANT USAGE ON SCHEMAS TO spannercg_reader';
  EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer GRANT SELECT ON TABLES TO spannercg_reader';

  -- Pre-create the shared catalog schema owned by `spannercg_writer` and backfill
  -- read-only privileges across any existing SpannerCG schemas.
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
END
$rds_bootstrap$;

-- Clear transient transaction-local password GUCs silently before commit.
SELECT
  pg_catalog.set_config('spannercg.writer_pw', '', true) IS NOT NULL AS writer_cleared,
  pg_catalog.set_config('spannercg.reader_pw', '', true) IS NOT NULL AS reader_cleared
\g /dev/null

COMMIT;

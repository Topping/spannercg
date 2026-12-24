-- SpannerCG AWS RDS for PostgreSQL 18+ / Aurora PostgreSQL Least-Privilege Bootstrap
-- (`deploy/aws-rds/bootstrap.sql`)
--
-- Run ONCE as the RDS master user (`postgres`, member of `rds_superuser`) with
-- TLS verification enabled (`sslmode=verify-full`):
--
--   export PGSSLROOTCERT="$HOME/.config/spannercg/rds-global-bundle.pem"
--   psql "postgresql://postgres@<rds-endpoint>:5432/postgres?sslmode=verify-full" \
--     -v ON_ERROR_STOP=1 -f deploy/aws-rds/bootstrap.sql
--
-- Prerequisites on the RDS / Aurora instance (`deploy/aws-rds/rds-reference.tf`):
--   * Engine version: PostgreSQL 18+ (`server_version_num >= 180000`)
--   * Parameter group: `rds.force_ssl = 1`, `password_encryption = scram-sha-256`
--   * Instance / cluster setting: `iam_database_authentication_enabled = true`
--     (exposes the built-in `rds_iam` role for 15-minute IAM token authentication)
--
-- What this script provisions (`REQ-AWS-01..03`, `REQ-PAR-01..02`):
--   1. Creates database `spannercg` (if not already created via Terraform/RDS API).
--   2. Connects to `spannercg`, revokes `CREATE ON SCHEMA public FROM PUBLIC`, and
--      enables optional built-in `pg_trgm` (used only when `SPANNERCG_NO_SEARCH_SHIM=1`).
--   3. Creates passwordless IAM-authenticated non-superuser roles:
--        - `spannercg_writer` (`GRANT rds_iam`, `GRANT CONNECT, CREATE, TEMPORARY ON DATABASE spannercg`)
--        - `spannercg_reader` (`GRANT rds_iam`, `GRANT CONNECT ON DATABASE spannercg`)
--   4. Configures `ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer` (including the
--      PostgreSQL 16-19+ `rds_superuser` role-membership handoff) so every catalog and
--      `cg-<slug>` schema/table created by `spannercg_writer` is automatically readable
--      by `spannercg_reader` with zero manual post-index GRANTs.

\set ON_ERROR_STOP on

-- Step 1: Create `spannercg` database idempotently (`CREATE DATABASE` cannot run inside a transaction).
SELECT 'CREATE DATABASE spannercg ENCODING ''UTF8'''
WHERE NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_database WHERE datname = 'spannercg'
)\gexec

\connect spannercg

BEGIN;

-- Step 2: Harden `public` schema & install optional built-in `pg_trgm`.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Step 3: Provision IAM-enabled non-superuser writer and reader roles.
DO $rds_bootstrap$
DECLARE
  v_db TEXT := pg_catalog.current_database();
  v_schema RECORD;
BEGIN
  IF pg_catalog.current_setting('server_version_num')::integer < 180000 THEN
    RAISE EXCEPTION 'SpannerCG requires AWS RDS / Aurora PostgreSQL 18 or newer (server reported %)',
      pg_catalog.current_setting('server_version');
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

  -- Attach AWS RDS IAM authentication (`aws rds generate-db-auth-token`).
  -- Note: `rds_iam` exists automatically on all AWS RDS & Aurora PostgreSQL clusters;
  -- guarded check keeps dry-run verification informative if `rds_iam` is absent.
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'rds_iam') THEN
    GRANT rds_iam TO spannercg_writer;
    GRANT rds_iam TO spannercg_reader;
  ELSE
    RAISE EXCEPTION 'Role "rds_iam" was not found. Run this script on AWS RDS / Aurora PostgreSQL (for self-hosted Postgres use deploy/postgres/init-roles.sql).';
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

COMMIT;

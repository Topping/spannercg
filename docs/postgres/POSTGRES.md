# PostgreSQL Backend Operational Documentation Index

The full operator & engineer runbook for deploying and running SpannerCG on **PostgreSQL 18–19+** (self-hosted Docker Compose + PgBouncer, vanilla bare-metal/VM PostgreSQL, and **AWS RDS / Aurora PostgreSQL + AWS RDS Proxy** with 15-minute IAM authentication) lives at the repository root:

- **[`../../POSTGRES.md`](../../POSTGRES.md) — Production Deployment & Operations Guide (`POSTGRES.md`)**

---

## Reference Deployment Templates (`deploy/`)

- **Self-Hosted Docker Compose (PostgreSQL 18 + PgBouncer `pool_mode = transaction`):**
  - [`../../deploy/docker-compose.postgres.yml`](../../deploy/docker-compose.postgres.yml) — Loopback-bound (`127.0.0.1:5432`, `127.0.0.1:6432`) Compose stack with healthchecks, persistent named volume `spannercg_pgdata`, and mandatory `${VAR:?...}` secret injection.
  - [`../../deploy/postgres/init-roles.sql`](../../deploy/postgres/init-roles.sql) — Least-privilege bootstrap SQL (`spannercg_writer`, `spannercg_reader`, `ALTER DEFAULT PRIVILEGES`, `pg_trgm`, and `pgbouncer.get_auth` SCRAM-SHA-256 lookup).
  - [`../../deploy/postgres/pgbouncer.ini`](../../deploy/postgres/pgbouncer.ini) — Transaction-mode PgBouncer configuration (`pool_mode = transaction`, `max_prepared_statements = 0`, `auth_type = scram-sha-256`).
  - [`../../deploy/postgres/.env.example`](../../deploy/postgres/.env.example) — Secret generation template (`deploy/.env`).
- **AWS RDS for PostgreSQL 18 / Aurora PostgreSQL & AWS RDS Proxy:**
  - [`../../deploy/aws-rds/rds-reference.tf`](../../deploy/aws-rds/rds-reference.tf) — Reference Terraform (`postgres18` parameter group with `rds.force_ssl = 1`, encrypted Multi-AZ RDS with `iam_database_authentication_enabled = true`, AWS RDS Proxy with `require_tls = true` & `iam_auth = "REQUIRED"`, and IAM policies).
  - [`../../deploy/aws-rds/bootstrap.sql`](../../deploy/aws-rds/bootstrap.sql) — One-time `rds_superuser` bootstrap creating `spannercg`, configuring `ALTER DEFAULT PRIVILEGES`, and provisioning `spannercg_writer` and `spannercg_reader` for either direct RDS `rds_iam` auth or AWS RDS Proxy `SECRETS` backend auth.
  - [`../../deploy/aws-rds/iam-policy-writer.json`](../../deploy/aws-rds/iam-policy-writer.json) & [`../../deploy/aws-rds/iam-policy-reader.json`](../../deploy/aws-rds/iam-policy-reader.json) — Least-privilege `rds-db:connect` IAM policies.

---

## Companion Architecture & Maintainer Specs (`docs/postgres/`)

- [`REQUIREMENTS.md`](REQUIREMENTS.md) — Normative `REQ-ISO-*`, `REQ-PAR-*`, `REQ-AWS-*`, and `REQ-SEC-*` invariants.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Choke-point adapter seams, schema-per-repo layout, `SearchShim` + `tsvector`/`pg_trgm` strategy, and `PostgresJobLedger` fencing design.
- [`UPSTREAM_SYNC_PLAYBOOK.md`](UPSTREAM_SYNC_PLAYBOOK.md) — Merging `upstream/main` while preserving the `<= 120` LOC upstream diff budget.
- [`IMPLEMENTATION_TRACKER.md`](IMPLEMENTATION_TRACKER.md) — Milestone status and `*-omni.test.ts` -> `*-pg.test.ts` parity matrix.

# Running SpannerCG on PostgreSQL 18+ (Self-Hosted & AWS RDS / Aurora)

SpannerCG supports **vanilla PostgreSQL 18 and 19+** (`backend: "postgres"`) as a first-class remote backend alongside Google Cloud Spanner and local Spanner Omni — with **zero third-party PostgreSQL extensions**, **zero Google Cloud SDK / `gcloud` / ADC calls**, and **100% compatibility with PgBouncer (`pool_mode = transaction`) and AWS RDS Proxy**.

---

## Table of Contents

1. [Architecture at a Glance](#1-architecture-at-a-glance)
2. [Quickstart A: Self-Hosted Docker Compose (PostgreSQL 18 + PgBouncer)](#2-quickstart-a-self-hosted-docker-compose-postgresql-18--pgbouncer)
3. [Quickstart B: Vanilla Bare-Metal / VM PostgreSQL 18–19+](#3-quickstart-b-vanilla-bare-metal--vm-postgresql-1819)
4. [Quickstart C: AWS RDS / Aurora PostgreSQL 18 + RDS Proxy (15-Min IAM Auth)](#4-quickstart-c-aws-rds--aurora-postgresql-18--rds-proxy-15-min-iam-auth)
5. [Least-Privilege Role Architecture (CI Writer vs. Attached Engineer)](#5-least-privilege-role-architecture-ci-writer-vs-attached-engineer)
6. [Configuration, CLI & Environment Variable Reference](#6-configuration-cli--environment-variable-reference)
7. [TLS `sslmode` Matrix](#7-tls-sslmode-matrix)
8. [Schema-per-Repo Tenancy, Backup / Restore & Lifecycle Operations](#8-schema-per-repo-tenancy-backup--restore--lifecycle-operations)
9. [Transaction-Pooler Guarantees (PgBouncer & AWS RDS Proxy)](#9-transaction-pooler-guarantees-pgbouncer--aws-rds-proxy)
10. [Troubleshooting Runbook](#10-troubleshooting-runbook)

---

## 1. Architecture at a Glance

- **Single Database, Schema-per-Repo Tenancy:**
  All repositories share **one PostgreSQL database** (default `spannercg`) and **one process-wide `pg.Pool`** (default `max: 16`, shared across all 64 `RepoRouter` handles):
  - Shared catalog & writer job ledger: schema `"codegraph_registry"` (or `"codegraph_registry_<slug>"` when `--registry-db <slug>` is customized).
  - Per-repository code graph: schema `"cg-<repo-slug>"` (for example, `acme/payments-service` -> `"cg-acme-payments-service"`).
- **Local Index, Remote Serve:**
  AST extraction (Rust `codegraph-kernel` + WASM Tree-sitter), SCIP compiler overlays, and multi-pass symbol resolution run locally in `node:sqlite` (or `$TMPDIR` when `--no-local-state` is active in CI), then stream finished graph deltas to PostgreSQL via columnar `UNNEST(...) ... ON CONFLICT DO UPDATE` bulk transactions (`<= 22` bind parameters regardless of batch size).
- **Exact BM25 Search Parity + Optional `pg_trgm` Fallback:**
  Attached MCP servers use `SearchShim` (`node:sqlite` FTS5) by default for 100% byte-identical BM25 ranking parity with local SQLite. Built-in `pg_trgm` is optional and used only when `SPANNERCG_NO_SEARCH_SHIM=1` enables server-side `tsvector` (`ts_rank_cd`) + trigram-indexed `LIKE` fallback. No `pgvector`, Apache AGE, or `pg_cron` extension is ever used.

---

## 2. Quickstart A: Self-Hosted Docker Compose (PostgreSQL 18 + PgBouncer)

[`deploy/docker-compose.postgres.yml`](deploy/docker-compose.postgres.yml) boots **PostgreSQL 18** (`postgres:18-alpine`) paired with **PgBouncer (`pool_mode = transaction`)** (`edoburu/pgbouncer:v1.24.1-p0`), bound strictly to loopback (`127.0.0.1:5432` and `127.0.0.1:6432`) by default.

### Step 1: Generate credentials and start the stack

```bash
cp deploy/postgres/.env.example deploy/.env
chmod 600 deploy/.env

# Populate deploy/.env with unique random secrets:
python3 - <<'PY'
import pathlib, secrets
env_path = pathlib.Path("deploy/.env")
text = env_path.read_text()
while "REPLACE_WITH_RANDOM_SECRET" in text:
    text = text.replace("REPLACE_WITH_RANDOM_SECRET", secrets.token_urlsafe(32), 1)
env_path.write_text(text)
PY

docker compose --env-file deploy/.env -f deploy/docker-compose.postgres.yml up -d
```

On first boot, [`deploy/postgres/init-roles.sql`](deploy/postgres/init-roles.sql) automatically:
1. Revokes `CREATE ON SCHEMA public FROM PUBLIC` and enables built-in `pg_trgm`.
2. Creates non-superuser writer role `spannercg_writer` and read-only engineer role `spannercg_reader` with `scram-sha-256` passwords.
3. Configures `ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer` so every future `cg-<slug>` schema and table created by `spannercg_writer` is automatically readable by `spannercg_reader`.
4. Configures `spannercg_pgbouncer` + `pgbouncer.get_auth(TEXT)` so both `spannercg_writer` and `spannercg_reader` authenticate cleanly through PgBouncer `:6432` without exposing superuser hashes.

### Step 2: Bootstrap the catalog schema (Platform / CI Writer)

Connect through PgBouncer (`127.0.0.1:6432`) as `spannercg_writer`:

```bash
set -a && . deploy/.env && set +a

PGPASSWORD="$SPANNERCG_WRITER_PASSWORD" \
  spannercg setup --backend postgres \
  --postgres-url "postgresql://spannercg_writer@127.0.0.1:6432/spannercg?sslmode=disable"
```

> **Credential safety:** `spannercg setup` and `spannercg connect` strip passwords before writing `~/.config/spannercg/config.json` (`0600`). At runtime, provide credentials via `PGPASSWORD`, `SPANNERCG_POSTGRES_PASSWORD_CMD`, or `SPANNERCG_POSTGRES_URL`.
>
> **Network note:** `?sslmode=disable` is appropriate **only** on local loopback (`127.0.0.1`). When exposing PgBouncer or PostgreSQL across a network/VPC, terminate TLS and use `?sslmode=verify-full` with `PGSSLROOTCERT`.

### Step 3: Index a repository

```bash
cd /path/to/your-repo
spannercg census --yes
PGPASSWORD="$SPANNERCG_WRITER_PASSWORD" spannercg index --scip index.scip
git add spannercg.json && git commit -m "spannercg: onboard to shared Postgres graph"
```

Add `--store-source` to `spannercg index` / `spannercg sync` if you want remote checkout-free source serving (`file_contents`) and live code search in `spannercg status --dashboard`.

### Step 4: Attach an engineer workstation (Read-Only)

Engineers attach using the `SELECT`-only `spannercg_reader` role — zero `CREATE` or DDL privileges required:

```bash
PGPASSWORD="$SPANNERCG_READER_PASSWORD" \
  spannercg connect --backend postgres \
  --postgres-url "postgresql://spannercg_reader@127.0.0.1:6432/spannercg?sslmode=disable"
```

Verify catalog and dashboard visibility:

```bash
PGPASSWORD="$SPANNERCG_READER_PASSWORD" spannercg repos
PGPASSWORD="$SPANNERCG_READER_PASSWORD" spannercg status --dashboard
```

---

## 3. Quickstart B: Vanilla Bare-Metal / VM PostgreSQL 18–19+

On an existing Ubuntu 26.04 / Debian / RHEL PostgreSQL 18 or 19 cluster:

1. **Create the `spannercg` database and run the least-privilege role bootstrap** as `postgres`:

   ```bash
   umask 077
   SPANNERCG_WRITER_PASSWORD="$(openssl rand -base64 32)"
   SPANNERCG_READER_PASSWORD="$(openssl rand -base64 32)"
   export SPANNERCG_WRITER_PASSWORD SPANNERCG_READER_PASSWORD

   # Optional: persist generated credentials to a 0600 root/operator secret file (never stdout):
   cat > "$HOME/.config/spannercg/pg-roles.env" <<EOF
   SPANNERCG_WRITER_PASSWORD=${SPANNERCG_WRITER_PASSWORD}
   SPANNERCG_READER_PASSWORD=${SPANNERCG_READER_PASSWORD}
   EOF

   psql -U postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE spannercg ENCODING 'UTF8';"
   psql -U postgres -d spannercg -v ON_ERROR_STOP=1 \
     -f deploy/postgres/init-roles.sql
   ```

2. **Initialize the catalog and onboard repositories** using `spannercg_writer`:

   ```bash
   export PGSSLROOTCERT="/etc/ssl/certs/postgres-ca.pem"
   export PGPASSWORD="$SPANNERCG_WRITER_PASSWORD"

   spannercg setup --backend postgres \
     --postgres-url "postgresql://spannercg_writer@pg.internal.example.com:5432/spannercg?sslmode=verify-full"
   ```

---

## 4. Quickstart C: AWS RDS / Aurora PostgreSQL 18 + RDS Proxy (15-Min IAM Auth)

[`deploy/aws-rds/`](deploy/aws-rds/) provides a complete reference setup for **AWS RDS for PostgreSQL 18** (or **Aurora PostgreSQL 18+**) with **AWS RDS Proxy**, mandatory TLS (`rds.force_ssl = 1`), and dynamic 15-minute IAM DB authentication tokens (`rds-db:connect`).

### Files in `deploy/aws-rds/`

| File | Purpose |
|---|---|
| [`deploy/aws-rds/rds-reference.tf`](deploy/aws-rds/rds-reference.tf) | Reference Terraform provisioning `postgres18` parameter group (`rds.force_ssl = 1`, `password_encryption = scram-sha-256`, `work_mem = 32768` kB, `maintenance_work_mem = 262144` kB), encrypted Multi-AZ RDS instance (`iam_database_authentication_enabled = true`), optional AWS RDS Proxy (`require_tls = true`, `iam_auth = "REQUIRED"`), and least-privilege IAM policies. |
| [`deploy/aws-rds/bootstrap.sql`](deploy/aws-rds/bootstrap.sql) | One-time SQL bootstrap run by `postgres` (`rds_superuser`) creating database `spannercg`, enabling `pg_trgm`, configuring `ALTER DEFAULT PRIVILEGES`, and provisioning `spannercg_writer` + `spannercg_reader` for either direct RDS IAM auth (`GRANT rds_iam`) or AWS RDS Proxy `SECRETS` backend auth. |
| [`deploy/aws-rds/iam-policy-writer.json`](deploy/aws-rds/iam-policy-writer.json) | IAM policy (`rds-db:connect`) for CI OIDC / ECS indexer roles authenticating as `spannercg_writer`. |
| [`deploy/aws-rds/iam-policy-reader.json`](deploy/aws-rds/iam-policy-reader.json) | IAM policy (`rds-db:connect`) for developer AWS SSO roles authenticating as `spannercg_reader`. |

### Step 1: Download the AWS RDS Global CA Bundle

```bash
mkdir -p "$HOME/.config/spannercg"
curl -fsSL https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem \
  -o "$HOME/.config/spannercg/rds-global-bundle.pem"

export PGSSLROOTCERT="$HOME/.config/spannercg/rds-global-bundle.pem"
```

### Step 2: Run one-time database & IAM-role bootstrap (`rds_superuser`)

```bash
# Topology A — Direct to AWS RDS / Aurora endpoint (passwordless rds_iam roles):
psql "postgresql://postgres@<rds-instance-endpoint>:5432/postgres?sslmode=verify-full" \
  -v ON_ERROR_STOP=1 \
  -f deploy/aws-rds/bootstrap.sql

# Topology B — Fronted by AWS RDS Proxy (`enable_rds_proxy = true` in rds-reference.tf):
SPANNERCG_WRITER_PASSWORD="<writer-secret-from-secrets-manager>" \
SPANNERCG_READER_PASSWORD="<reader-secret-from-secrets-manager>" \
psql "postgresql://postgres@<rds-instance-endpoint>:5432/postgres?sslmode=verify-full" \
  -v ON_ERROR_STOP=1 \
  -f deploy/aws-rds/bootstrap.sql
```

> **Direct RDS `rds_iam` vs. AWS RDS Proxy `SECRETS` Backend Auth:**
> On AWS RDS / Aurora PostgreSQL, **`rds_iam` and SCRAM password login are mutually exclusive per database role** (granting `rds_iam` disables password authentication for that role):
> - **Topology A — Direct to RDS / Aurora endpoint:** Run `bootstrap.sql` with `SPANNERCG_WRITER_PASSWORD` and `SPANNERCG_READER_PASSWORD` unset. `spannercg_writer` and `spannercg_reader` carry `GRANT rds_iam` and **zero static passwords** — RDS validates 15-minute `aws rds generate-db-auth-token` tokens natively.
> - **Topology B — Through AWS RDS Proxy (`aws_db_proxy`):** Clients **still** authenticate to RDS Proxy exclusively with 15-minute IAM tokens (`iam_auth = "REQUIRED"` + `rds-db:connect`), while RDS Proxy authenticates its backend pool to the RDS instance via AWS Secrets Manager (`auth_scheme = "SECRETS"`, `proxy_role_secret_arns` in `rds-reference.tf`). Pass those Secrets Manager passwords (`SPANNERCG_WRITER_PASSWORD` / `SPANNERCG_READER_PASSWORD`) when running `bootstrap.sql` so backend SCRAM authentication is enabled and `rds_iam` is not attached to the backend PostgreSQL roles.

### Step 3: Configure Dynamic 15-Minute IAM Token Rotation (`SPANNERCG_POSTGRES_PASSWORD_CMD`)

SpannerCG's pool manager (`src/backends/postgres/pg-pool.ts`) passes an async `password: () => Promise<string>` callback into `pg.Pool` backed by `DynamicPasswordCache`:
- Tokens are fetched single-flight via `SPANNERCG_POSTGRES_PASSWORD_CMD` and cached in memory for **5 minutes** (`SPANNERCG_PG_PASSWORD_TTL_MS=300000`, safely inside AWS RDS IAM's 15-minute token lifetime).
- Long-lived MCP daemons (`spannercg daemon` / `spannercg serve`) rotate tokens seamlessly on new pool connections with **zero restarts**.
- If a cached token is ever rejected with `SQLSTATE 28P01` or `28000` (RDS IAM PAM), the pool automatically invalidates the cache and retries once transparently.

**Platform / CI Writer setup:**

```bash
export RDS_HOST="spannercg-pg-proxy.proxy-abcdefghijkl.us-east-1.rds.amazonaws.com"
export AWS_REGION="us-east-1"
export PGSSLROOTCERT="$HOME/.config/spannercg/rds-global-bundle.pem"
export SPANNERCG_POSTGRES_PASSWORD_CMD="aws rds generate-db-auth-token --hostname ${RDS_HOST} --port 5432 --region ${AWS_REGION} --username spannercg_writer"

spannercg setup --backend postgres \
  --postgres-url "postgresql://spannercg_writer@${RDS_HOST}:5432/spannercg?sslmode=verify-full"
```

**Engineer Workstation Read-Only Attach (`spannercg connect`):**

Add the three exports below to `~/.zshrc` / `~/.bashrc` (assuming AWS SSO credentials are active), then run `spannercg connect` once:

```bash
export PGSSLROOTCERT="$HOME/.config/spannercg/rds-global-bundle.pem"
export SPANNERCG_POSTGRES_PASSWORD_CMD="aws rds generate-db-auth-token --hostname ${RDS_HOST} --port 5432 --region ${AWS_REGION} --username spannercg_reader"

spannercg connect --backend postgres \
  --postgres-url "postgresql://spannercg_reader@${RDS_HOST}:5432/spannercg?sslmode=verify-full"
```

**Stateless CI Incremental Sync (GitHub Actions + AWS OIDC):**

```yaml
- name: Sync code graph delta to AWS RDS PostgreSQL
  env:
    PGSSLROOTCERT: /etc/ssl/certs/rds-global-bundle.pem
    SPANNERCG_POSTGRES_URL: postgresql://spannercg_writer@${{ vars.RDS_HOST }}:5432/spannercg?sslmode=verify-full
    SPANNERCG_POSTGRES_PASSWORD_CMD: >-
      aws rds generate-db-auth-token
      --hostname ${{ vars.RDS_HOST }}
      --port 5432
      --region ${{ vars.AWS_REGION }}
      --username spannercg_writer
  run: spannercg sync --no-local-state --scip index.scip
```

---

## 5. Least-Privilege Role Architecture (CI Writer vs. Attached Engineer)

SpannerCG never requires `SUPERUSER`, `rds_superuser`, `CREATEDB`, or `CREATEROLE` at runtime (`REQ-AWS-01`):

| Role | Used By | Database Privileges | Schema & Table Privileges |
|---|---|---|---|
| `spannercg_writer` | `spannercg setup`, `index`, `sync`, `drop-repo` (CI & platform operators) | `CONNECT, CREATE, TEMPORARY ON DATABASE spannercg` (`NOSUPERUSER NOCREATEDB NOCREATEROLE`) | Creates and owns `"codegraph_registry"` and per-repo `"cg-<slug>"` schemas; full DML (`SELECT, INSERT, UPDATE, DELETE`) and `DROP SCHEMA` on schemas it owns. |
| `spannercg_reader` | `spannercg connect`, `repos`, `status`, `explore`, MCP agent daemon (engineer laptops) | `CONNECT ON DATABASE spannercg` (`NOSUPERUSER NOCREATEDB NOCREATEROLE`) | `USAGE` on `"codegraph_registry"` and `"cg-<slug>"` schemas + `SELECT` on all tables inside those schemas. Executes **zero DDL** and **zero writes**. |

### Automatic vs. Per-Repo Restricted Read Access

- **Team-wide read access (default in `init-roles.sql` & `aws-rds/bootstrap.sql`):**
  PostgreSQL 18+ supports default privileges on both **schemas** and **tables**:
  ```sql
  GRANT spannercg_writer TO CURRENT_USER; -- required for non-superuser / rds_superuser on PG 16+
  ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer GRANT USAGE ON SCHEMAS TO spannercg_reader;
  ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer GRANT SELECT ON TABLES TO spannercg_reader;
  ```
  Every new repository onboarded via `spannercg index` automatically inherits `USAGE` + `SELECT` for `spannercg_reader`.
- **Per-repo restricted read access (multi-team isolation):**
  Omit `ALTER DEFAULT PRIVILEGES ... GRANT USAGE ON SCHEMAS TO spannercg_reader` and grant schema `USAGE` + `SELECT` selectively per repository:
  ```sql
  GRANT USAGE ON SCHEMA codegraph_registry TO team_payments_reader;
  GRANT SELECT ON ALL TABLES IN SCHEMA codegraph_registry TO team_payments_reader;

  GRANT USAGE ON SCHEMA "cg-acme-payments-service" TO team_payments_reader;
  GRANT SELECT ON ALL TABLES IN SCHEMA "cg-acme-payments-service" TO team_payments_reader;
  ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer IN SCHEMA "cg-acme-payments-service"
    GRANT SELECT ON TABLES TO team_payments_reader;
  ```

---

## 6. Configuration, CLI & Environment Variable Reference

### Machine Config (`~/.config/spannercg/config.json`) vs. Repo Config (`spannercg.json`)

- **`~/.config/spannercg/config.json`** (mode `0600`, machine-local, written by `spannercg setup` or `spannercg connect`):
  ```json
  {
    "backend": "postgres",
    "postgresUrl": "postgresql://spannercg_reader@rds-proxy.internal:5432/spannercg?sslmode=verify-full",
    "registryDatabase": "codegraph-registry"
  }
  ```
  Userinfo passwords and `?password=` / `?passwd=` / `?pwd=` / `?sslpassword=` query parameters are stripped via `stripPostgresUrlCredentials` before persistence (`REQ-SEC-02`).
- **`spannercg.json`** (committed to each indexed repository):
  ```json
  {
    "repoId": "acme/payments-service",
    "exclude": ["dist/**", "coverage/**"]
  }
  ```
  Contains **only** repository identity and corpus settings — never database hostnames, URLs, or secrets.

### Connection Resolution Precedence

SpannerCG resolves connection coordinates in two strict layers (`src/db/connection-profile.ts`):
1. **Layer 1 (Connection Identity — All-from-Env OR All-from-File):**
   - If `SPANNERCG_POSTGRES_URL` (or `SPANNERCG_SPANNER_BACKEND=postgres` / `SPANNERCG_BACKEND=postgres`) is set in the environment, Layer 1 resolves 100% from environment variables (ideal for stateless CI runners with zero `config.json`).
   - Otherwise, Layer 1 reads `~/.config/spannercg/config.json`.
   - Do not mix Cloud Spanner (`SPANNERCG_SPANNER_PROJECT`, `SPANNERCG_SPANNER_INSTANCE`) or Omni (`SPANNERCG_SPANNER_ENDPOINT`) variables with PostgreSQL variables.
2. **Layer 2 (Catalog Selector):**
   - `SPANNERCG_REGISTRY_DATABASE` (or `--registry-db`) overrides `registryDatabase` in `config.json`.

### Key CLI Commands

| Command | Role Required | Description |
|---|---|---|
| `spannercg setup --backend postgres --postgres-url <url> [--registry-db <slug>] [--reconfigure]` | `spannercg_writer` | Verify PG 18+ & writer privileges, bootstrap `"codegraph_registry"`, and save non-secret machine config. |
| `spannercg connect --backend postgres --postgres-url <url> [--registry-db <slug>] [--reconfigure]` | `spannercg_reader` | Verify read-only catalog access (zero DDL), save non-secret machine config, and wire coding-agent MCP configs. |
| `spannercg census [--yes]` | Local only | Scan repository language layout and write recommended excludes to `spannercg.json`. |
| `spannercg index [--scip <file-or-dir>] [--store-source] [--no-local-state]` | `spannercg_writer` | Build full graph in local/temp SQLite, publish `"cg-<slug>"` + catalog symbols, and record `repoId` in `spannercg.json`. |
| `spannercg sync [--scip <file-or-dir>] [--store-source] [--no-local-state]` | `spannercg_writer` | Incrementally hydrate changed neighborhood (when `--no-local-state`) and push only file/node/edge/symbol deltas. |
| `spannercg repos` | `spannercg_reader` | List all indexed repositories, commit SHAs, languages, and health from `"codegraph_registry"`. |
| `spannercg status [--dashboard]` | `spannercg_reader` | Show terminal health table or launch the local web dashboard & remote code search portal. |
| `spannercg drop-repo <repoId> [--yes]` | `spannercg_writer` | Purge repository records from `"codegraph_registry"` and execute `DROP SCHEMA IF EXISTS "cg-<slug>" CASCADE`. |

### Environment Variable Reference

| Variable | Default | Description |
|---|---|---|
| `SPANNERCG_POSTGRES_URL` | *(from `config.json`)* | PostgreSQL 18+ URI (`postgresql://user@host:5432/spannercg?sslmode=verify-full`). |
| `SPANNERCG_SPANNER_BACKEND` / `SPANNERCG_BACKEND` | `postgres` *(when `SPANNERCG_POSTGRES_URL` set)* | Explicit backend selector (`cloud`, `omni`, or `postgres`). |
| `SPANNERCG_POSTGRES_PASSWORD_CMD` | *(unset)* | Shell command printing a password or IAM token to `stdout` (e.g. `aws rds generate-db-auth-token ...`). Timed out at `10000` ms; command text and stderr are never echoed in errors. |
| `SPANNERCG_PG_PASSWORD_TTL_MS` | `300000` *(5 min)* | Cache TTL in milliseconds for `SPANNERCG_POSTGRES_PASSWORD_CMD` tokens (`0` disables caching; auto-invalidated on `28P01` / `28000`). |
| `PGPASSWORD` | *(unset)* | Static password read by `pg-pool.ts` when neither URL userinfo nor `SPANNERCG_POSTGRES_PASSWORD_CMD` is used. |
| `PGSSLROOTCERT` | *(unset)* | Filesystem path to PEM root CA certificate bundle (e.g. AWS RDS `global-bundle.pem`). Overridden by URL `?sslrootcert=`. |
| `PGSSLMODE` | *(unset)* | Fallback TLS mode when `?sslmode=` is absent from the URL (`disable`, `allow`, `prefer`, `no-verify`, `require`, `verify-ca`, `verify-full`). |
| `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER` | `5432`, `spannercg`, `postgres` | Discrete libpq coordinate defaults used during `spannercg setup` / `connect` URL prefill and fallback field resolution. |
| `SPANNERCG_REGISTRY_DATABASE` | `codegraph-registry` | Logical catalog name (`codegraph-registry` -> schema `"codegraph_registry"`; custom `<slug>` -> `"codegraph_registry_<slug>"`). |
| `SPANNERCG_PG_POOL_MAX` | `16` | Maximum connections in the process-wide shared `pg.Pool`. |
| `SPANNERCG_PG_UNNEST_MAX_BYTES` | `33554432` *(32 MiB)* | Maximum UTF-8 payload bytes per columnar `UNNEST(...)` batch statement alongside row-count chunk ceilings. |
| `SPANNERCG_PG_GQL_TIMEOUT_MS` | `30000` *(30 s)* | Transaction-local `statement_timeout` in ms (`100` ms floor) bounding server-side recursive closure and flow-witness queries. |
| `SPANNERCG_PG_JOB_RETENTION_MS` | `7776000000` *(90 days)* | Retention window in ms for opportunistic cleanup of terminal `index_jobs` rows during `JobLedger.claim()`. |
| `SPANNERCG_JOB_TTL_MS` | `120000` *(2 min, `5000` ms floor)* | Writer job heartbeat lease timeout in ms before a crashed writer's lease becomes eligible for epoch-fenced takeover. |
| `SPANNERCG_NO_SEARCH_SHIM` | *(unset)* | Set to `1` to disable client-side `SearchShim` (`node:sqlite` FTS5) and use server-side `tsvector` + optional `pg_trgm` `LIKE` fallback. |
| `SPANNERCG_SKIP_SPANNER_PREFLIGHT` | *(unset)* | Set to `1` to bypass startup connectivity/version/schema preflight checks. |

---

## 7. TLS `sslmode` Matrix

`resolvePostgresSslConfig` (`src/backends/postgres/pg-pool.ts`) implements full libpq-aligned TLS modes without relying on `node-postgres` `connectionString` parsing:

| `sslmode` | Encrypts Traffic | Verifies CA Chain | Verifies Hostname / SAN | Requires `PGSSLROOTCERT` / `sslrootcert`? | Recommended Use |
|---|---|---|---|---|---|
| `disable` | No | No | No | No | Local loopback (`127.0.0.1`) or Unix domain sockets only. |
| `allow` | Opportunistic upgrade | No | No | Optional | Legacy dual-mode dev servers (upgrades & locks to TLS if server enforces `rds.force_ssl = 1`). |
| `prefer` | Opportunistic TLS first | No | No | Optional | Local dev (locks to TLS once handshake succeeds; never downgrades on auth failure). |
| `no-verify` | **Yes** | No | No | Optional | Self-signed dev/staging certificates without a distributed CA file. |
| `require` | **Yes** | Yes *if CA provided*, else No | No | Optional | Encrypted VPC links where CA verification is optional unless `PGSSLROOTCERT` is set. |
| `verify-ca` | **Yes** | **Yes** | No | **Yes (fails closed if missing)** | Private CAs where connections route via IP/CNAME without matching leaf SANs. |
| `verify-full` | **Yes** | **Yes** | **Yes** | Yes for private/AWS RDS CA (uses system trust store if unset) | **Production standard (AWS RDS, Aurora, RDS Proxy, enterprise Postgres).** |

---

## 8. Schema-per-Repo Tenancy, Backup / Restore & Lifecycle Operations

### Strict Schema Naming & Injection Safety (`quotePgSchema`)

PostgreSQL cannot bind schema identifiers as `$1` parameters. Every schema reference in SpannerCG passes through `quotePgSchema()` (`src/backends/postgres/pg-ident.ts`), enforcing disjoint regex allowlists:
- **Catalog schemas:** `/^codegraph[_-]registry(?:_[a-z0-9_]{1,44})?$/` (default `"codegraph_registry"`).
- **Per-repo graph schemas:** `/^cg-[a-z0-9-]{1,60}$/` (e.g. `"cg-acme-payments-service"`).
- System schemas (`public`, `information_schema`, `pg_*`) are rejected unconditionally.

### Inspecting Schemas and Storage Sizes

```sql
SELECT
  n.nspname AS schema_name,
  pg_size_pretty(sum(pg_total_relation_size(c.oid))) AS total_size,
  count(c.oid) AS relation_count
FROM pg_catalog.pg_namespace AS n
LEFT JOIN pg_catalog.pg_class AS c
  ON c.relnamespace = n.oid AND c.relkind IN ('r', 'm')
WHERE n.nspname ~ '^(?:cg-[a-z0-9-]{1,60}|codegraph_registry(?:_[a-z0-9_]{1,44})?)$'
GROUP BY n.nspname
ORDER BY sum(pg_total_relation_size(c.oid)) DESC NULLS LAST;
```

### Backup and Restore (`pg_dump` / `pg_restore`)

- **Full database backup (catalog + all repositories):**
  ```bash
  pg_dump --format=custom --no-owner --no-privileges \
    --dbname="postgresql://spannercg_reader@127.0.0.1:5432/spannercg" \
    --file="spannercg-full-$(date +%F).dump"
  ```
- **Single-repository schema snapshot (`cg-<slug>`):**
  ```bash
  pg_dump --format=custom --schema="cg-acme-payments-service" \
    --dbname="postgresql://spannercg_reader@127.0.0.1:5432/spannercg" \
    --file="cg-acme-payments-service.dump"
  ```
- **Restore into a target PostgreSQL 18+ database:**
  ```bash
  pg_restore --no-owner --no-privileges --clean --if-exists \
    --dbname="postgresql://spannercg_writer@127.0.0.1:5432/spannercg" \
    spannercg-full-2026-12-24.dump
  ```
  *(Note: code graphs are also 100% reproducible from Git + SCIP artifacts at any time via `spannercg index --no-local-state`.)*

### Dropping and Re-Onboarding a Repository

```bash
spannercg drop-repo acme/payments-service --yes
```

On PostgreSQL, `drop-repo` deletes the repository's catalog rows (`ON DELETE CASCADE` cleans `registry_files`, `symbol_defs`, `symbol_refs`, `index_jobs`, `job_planned_files`, `job_events`) and executes `DROP SCHEMA IF EXISTS "cg-acme-payments-service" CASCADE` atomically in milliseconds — re-running `spannercg index` immediately afterward works with zero cooldown.

---

## 9. Transaction-Pooler Guarantees (PgBouncer & AWS RDS Proxy)

SpannerCG's PostgreSQL backend is engineered from the ground up for **transaction-mode connection multiplexers** (`PgBouncer pool_mode = transaction` and **AWS RDS Proxy**) and verified on every CI push in [`.github/workflows/postgres-ci.yml`](.github/workflows/postgres-ci.yml):

1. **Zero `SET search_path`:** Every SQL statement explicitly qualifies every table (`"cg-acme-payments".nodes`, `"codegraph_registry".repos`), enforced statically by `__tests__/postgres-architecture-guards.test.ts`.
2. **Zero Session Advisory Locks:** DDL bootstrap and metadata CAS fences use transaction-scoped `pg_advisory_xact_lock(...)` inside explicit `BEGIN ... COMMIT` blocks, releasing automatically on transaction end.
3. **Zero Session-PinnedGUCs:** Query timeouts (`SPANNERCG_PG_GQL_TIMEOUT_MS`) use transaction-local `set_config('statement_timeout', $1, true)`, resetting automatically at `COMMIT`/`ROLLBACK` without triggering AWS RDS Proxy session pinning.
4. **Zero Named Session `PREPARE` Statements:** All queries execute via unnamed extended-query protocol binds, allowing `max_prepared_statements = 0` on PgBouncer without protocol collisions.
5. **Non-Blocking Writer Fencing:** `PostgresJobLedger` locks `repos` rows with `SELECT ... FOR NO KEY UPDATE`, serializing rival writers while never blocking `FOR KEY SHARE` foreign-key checks from concurrent `pushFileBundles` child inserts.

---

## 10. Troubleshooting Runbook

| Symptom / Error Message | Cause | Resolution |
|---|---|---|
| `PostgreSQL 18 or newer is required (connected server reported PostgreSQL ...)` | Connected server has `server_version_num < 180000`. | Upgrade the instance or container image to PostgreSQL **18+** (`postgres:18-alpine`, `postgres:19-alpine`, or AWS RDS PostgreSQL 18). |
| `PostgreSQL server rejected unencrypted connection (... no encryption)` (`SQLSTATE 28000`) | Server enforces `rds.force_ssl = 1` / `hostssl` in `pg_hba.conf`, while client connected without TLS. | Append `?sslmode=verify-full` (with `PGSSLROOTCERT=/path/to/rds-global-bundle.pem`) or `?sslmode=require` to `SPANNERCG_POSTGRES_URL`. |
| `PostgreSQL authentication failed (... password authentication failed / PAM authentication failed)` (`28P01` / `28000`) | Wrong `PGPASSWORD`, expired/misconfigured IAM token, missing `GRANT rds_iam`, or wrong `--hostname`/`--port`/`--region` in `SPANNERCG_POSTGRES_PASSWORD_CMD`. | Verify `PGPASSWORD` or test `$SPANNERCG_POSTGRES_PASSWORD_CMD` directly in your shell; on RDS verify `GRANT rds_iam TO <role>;` and IAM `rds-db:connect` resource ARN (`dbi-...` vs `prx-...` resource ID, **not** DB identifier name!). |
| `PostgreSQL dynamic password command failed (SPANNERCG_POSTGRES_PASSWORD_CMD timed out / exit code ...)` | `aws` CLI missing from `PATH` (common in GUI IDE MCP daemons!), expired AWS SSO session, or command printed empty stdout. | Run `aws sts get-caller-identity` (or `aws sso login`), ensure `aws` has an absolute path or valid `PATH` in your agent environment, and confirm the command prints a token within 10s. |
| `PostgreSQL database on postgres @ ... does not exist` (`SQLSTATE 3D000`) | Target database (`spannercg`) has not been created yet. | Connect to `postgres` maintenance DB as administrator and run `CREATE DATABASE spannercg ENCODING 'UTF8';` (or run `deploy/aws-rds/bootstrap.sql`). |
| `Insufficient PostgreSQL privileges ... lacks schema-creation privileges` (`SQLSTATE 42501` during `setup` / `index`) | Writer role lacks `CREATE` on database, or an engineer ran `spannercg setup` instead of `spannercg connect`. | For writers: run `GRANT CONNECT, CREATE, TEMPORARY ON DATABASE spannercg TO spannercg_writer;`. For read-only engineers: run `spannercg connect --backend postgres` instead of `setup`. |
| `Your PostgreSQL role cannot read catalog schema "codegraph_registry"` (`42501` during `connect` / MCP) | Reader role lacks `USAGE` on `"codegraph_registry"` or `"cg-<slug>"`, or lacks `SELECT` on tables. | Re-run [`deploy/postgres/init-roles.sql`](deploy/postgres/init-roles.sql) / [`deploy/aws-rds/bootstrap.sql`](deploy/aws-rds/bootstrap.sql) to backfill `GRANT USAGE ON SCHEMA ...` + `GRANT SELECT ON ALL TABLES IN SCHEMA ...` and set `ALTER DEFAULT PRIVILEGES`. |
| `Catalog schema "codegraph_registry" does not exist ... yet` (during `connect`) | No platform writer has initialized the instance yet, or `--registry-db` does not match the writer's catalog slug. | Run `spannercg setup --backend postgres` (or `spannercg index`) once as `spannercg_writer` first, and verify `--registry-db` / `SPANNERCG_REGISTRY_DATABASE`. |
| `canceling statement due to statement timeout` (`SQLSTATE 57014`) on very deep monorepo closure traversal | Server-side closure query exceeded `SPANNERCG_PG_GQL_TIMEOUT_MS` (`30000` ms default). | Increase `SPANNERCG_PG_GQL_TIMEOUT_MS` (for example `SPANNERCG_PG_GQL_TIMEOUT_MS=60000`) and ensure `ANALYZE` has run after large bulk imports. |

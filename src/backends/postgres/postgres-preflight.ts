/**
 * PostgreSQL Connectivity, Server-Version & Schema Preflight
 * (`src/backends/postgres/postgres-preflight.ts`).
 *
 * Implements the never-throwing preflight contract for `backend === 'postgres'`
 * (`REQ-PAR-02`, `REQ-AWS-01..03`, `REQ-SEC-01..03`):
 *   1. Validates connection coordinates and acquires the shared `pg.Pool`
 *      (exercising TLS + `SPANNERCG_POSTGRES_PASSWORD_CMD` dynamic auth).
 *   2. Verifies TCP/TLS/auth connectivity and PostgreSQL 18+ server version
 *      (`server_version_num >= 180000`).
 *   3. Validates explicit `database` schema names against `quotePgSchema` and
 *      probes physical schema existence via `to_regnamespace($1)` +
 *      `has_schema_privilege(current_user, $1, 'USAGE')` (unlike
 *      `information_schema.schemata`, which hides unprivileged schemas!) plus
 *      `project_metadata.schema_version` presence on graph schemas.
 *   4. Classifies PostgreSQL `SQLSTATE` (`sqlState` / `code`) and socket errors
 *      into redacted, actionable operator guidance (including `28000` TLS /
 *      `rds.force_ssl=1` guidance) without ever leaking credentials.
 */

import {
  SpannerConfigError,
  formatSpannerBackendLabel,
  toConnectionProfile,
  type SpannerCoordsLike,
} from '../../db/connection-profile';
import type { SpannerBackendConfig } from '../../db/spanner-config';
import type { SpannerPreflightResult } from '../../db/spanner-preflight';
import {
  PG_GRAPH_SCHEMA_RE,
  PG_REGISTRY_SCHEMA_RE,
  quotePgSchema,
  redactPostgresError,
  redactPostgresUrl,
  toPgRegistrySchema,
} from './pg-ident';
import { getSharedPostgresPool, type QueryResultRow } from './pg-pool';
import {
  classifyPostgresGrpcCode,
  extractPgSqlState,
  isPgUndefinedTableError,
} from './postgres-graph-store';

export const MIN_PG_SERVER_VERSION_NUM = 180_000;

export interface PgPreflightQueryClient {
  query<R extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: unknown[]
  ): Promise<{ rows: R[] }>;
}

export interface PostgresPreflightOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly pool?: PgPreflightQueryClient;
}

const PG_TLS_REQUIRED_MSG_RE =
  /no encryption|SSL off|SSL.*required|must use SSL|pg_hba\.conf.*SSL|encryption is required/i;

const PG_EVIDENCE_MSG_RE =
  /\bpg_hba\.conf\b|\bpostgres(?:ql)?:\/|\bSPANNERCG_POSTGRES|\bPGPASSWORD\b|\bPGSSL/i;

const PG_SQLSTATE_RE = /^[0-9A-Z]{5}$/;

function hasExplicitPostgresEvidence(
  err: unknown,
  sqlState: string | undefined,
  cleanMsg: string,
  knownPostgresContext = false
): boolean {
  if (knownPostgresContext) return true;
  if (typeof sqlState === 'string' && PG_SQLSTATE_RE.test(sqlState)) return true;
  if (PG_EVIDENCE_MSG_RE.test(cleanMsg)) return true;
  if (err && typeof err === 'object') {
    const rec = err as { severity?: unknown; routine?: unknown };
    if (typeof rec.severity === 'string' && typeof rec.routine === 'string') {
      return true;
    }
  }
  return false;
}

/**
 * Return an actionable, credential-redacted remediation hint when `err` is a
 * PostgreSQL authentication, TLS-required (`28000` `no encryption`), or
 * `SPANNERCG_POSTGRES_PASSWORD_CMD` token failure, or `null` when `err` is not
 * a PostgreSQL auth/handshake failure.
 *
 * Strictly gated on explicit PostgreSQL evidence (`sqlState`, `pg_hba.conf`,
 * `postgres://`, `SPANNERCG_POSTGRES*`, `pg` `DatabaseError` fields, or an
 * explicit `backend === 'postgres'` caller context) so config-free
 * `authErrorHint(err)` NEVER misclassifies Cloud Spanner gRPC OpenSSL errors.
 */
export function postgresAuthErrorHint(
  err: unknown,
  opts?: { knownPostgresContext?: boolean }
): string | null {
  if (!err || (typeof err !== 'object' && typeof err !== 'string')) return null;
  const sqlState = typeof err === 'object' ? extractPgSqlState(err) : undefined;
  const rawMsg =
    err instanceof Error
      ? err.message
      : typeof err === 'object' && typeof (err as { message?: unknown }).message === 'string'
        ? (err as { message: string }).message
        : String(err);
  const cleanMsg = redactPostgresUrl(rawMsg);

  if (/SPANNERCG_POSTGRES_PASSWORD_CMD/i.test(cleanMsg)) {
    return (
      `PostgreSQL dynamic password command failed (${cleanMsg}). ` +
      'Verify SPANNERCG_POSTGRES_PASSWORD_CMD (for example `aws rds generate-db-auth-token ...`) outputs a valid token to stdout.'
    );
  }

  if (!hasExplicitPostgresEvidence(err, sqlState, cleanMsg, opts?.knownPostgresContext)) {
    return null;
  }

  if (PG_TLS_REQUIRED_MSG_RE.test(cleanMsg)) {
    return (
      `PostgreSQL server rejected unencrypted connection (${cleanMsg}). ` +
      'Configure TLS by adding `?sslmode=require` (or `?sslmode=verify-full` with `PGSSLROOTCERT` for AWS RDS) to SPANNERCG_POSTGRES_URL, then retry.'
    );
  }

  if (
    sqlState === '28P01' ||
    sqlState === '28000' ||
    /password authentication failed for user|PAM authentication failed/i.test(cleanMsg)
  ) {
    return (
      `PostgreSQL authentication failed (${cleanMsg}). ` +
      'Verify the username and password in SPANNERCG_POSTGRES_URL / PGPASSWORD ' +
      '(or verify SPANNERCG_POSTGRES_PASSWORD_CMD if using AWS RDS IAM authentication), then retry.'
    );
  }

  return null;
}

/**
 * Pure classification of a PostgreSQL connectivity, privilege, or timeout
 * failure into user-facing, credential-redacted guidance.
 */
export function classifyPostgresPreflightError(
  err: unknown,
  cfg?: SpannerCoordsLike & { database?: string }
): string {
  const authHint = postgresAuthErrorHint(err, {
    knownPostgresContext: cfg?.backend === 'postgres' || Boolean(cfg?.postgresUrl),
  });
  if (authHint) return authHint;

  const redacted = redactPostgresError(err);
  const sqlState = extractPgSqlState(redacted) ?? extractPgSqlState(err);
  const numCode =
    err && typeof err === 'object' && typeof (err as { code?: unknown }).code === 'number'
      ? (err as { code: number }).code
      : undefined;
  const grpcCode =
    (err && typeof err === 'object' ? (err as { grpcCode?: number }).grpcCode : undefined) ??
    numCode ??
    classifyPostgresGrpcCode(sqlState);
  const label = cfg ? formatSpannerBackendLabel(cfg) : 'postgres';

  if (err instanceof SpannerConfigError) {
    return `PostgreSQL configuration error: ${redacted.message}`;
  }

  if (sqlState === '3D000') {
    return (
      `PostgreSQL database on ${label} does not exist (${redacted.message}). ` +
      'Create the target database first (for example `CREATE DATABASE spannercg;`), then retry.'
    );
  }

  if (sqlState === '42501' || grpcCode === 7) {
    return (
      `Insufficient PostgreSQL privileges on ${label} (${redacted.message}). ` +
      'Writers require `GRANT CONNECT, CREATE ON DATABASE <db> TO <role>`; read-only attached users require schema USAGE and table read privileges.'
    );
  }

  if (sqlState === '57014' || sqlState === 'ETIMEDOUT' || grpcCode === 4) {
    return (
      `PostgreSQL (${label}) timed out while responding (${redacted.message}). ` +
      'Nothing was corrupted — check server load, network security groups, or pooler health, then re-run.'
    );
  }

  if (
    grpcCode === 14 ||
    /ECONNREFUSED|ECONNRESET|ENOTFOUND|EHOSTUNREACH|ENETUNREACH|cannot connect now|too many clients/i.test(
      redacted.message
    )
  ) {
    return (
      `Could not reach PostgreSQL (${label}): ${redacted.message}. ` +
      'Verify the PostgreSQL server or RDS Proxy is running, reachable, and TLS settings (sslmode / PGSSLROOTCERT) match.'
    );
  }

  return `PostgreSQL preflight failed (${label}): ${redacted.message}`;
}

/**
 * Run non-throwing PostgreSQL preflight checks (connectivity, PG 18+ version
 * floor, strict target schema validation, physical schema existence, `USAGE`
 * privilege, and graph stamp presence). Never throws — failures land in `.error`.
 */
export async function preflightPostgres(
  cfg: SpannerBackendConfig & { postgresUrl?: string },
  opts?: PostgresPreflightOptions
): Promise<SpannerPreflightResult> {
  const env = opts?.env ?? process.env;
  const out: SpannerPreflightResult = {
    checked: true,
    ok: false,
    instanceExists: false,
    databaseExists: false,
    hasGraph: false,
  };

  if (env.SPANNERCG_SKIP_SPANNER_PREFLIGHT === '1') {
    return { ...out, checked: false, ok: true };
  }

  const rawDb = typeof cfg.database === 'string' ? cfg.database.trim() : '';
  let targetSchema: string | null = null;
  let quotedSchema: string | null = null;
  let isGraphSchema = false;

  if (rawDb) {
    try {
      if (PG_GRAPH_SCHEMA_RE.test(rawDb)) {
        targetSchema = rawDb;
        quotedSchema = quotePgSchema(targetSchema);
        isGraphSchema = true;
      } else if (PG_REGISTRY_SCHEMA_RE.test(rawDb)) {
        targetSchema = toPgRegistrySchema(rawDb);
        quotedSchema = quotePgSchema(targetSchema);
      } else {
        // Trigger canonical `quotePgSchema` validation failure wrapped as SpannerConfigError.
        quotePgSchema(rawDb);
      }
    } catch (schemaErr) {
      const msg = schemaErr instanceof Error ? schemaErr.message : String(schemaErr);
      out.error = classifyPostgresPreflightError(new SpannerConfigError(msg), cfg);
      return out;
    }
  }

  let pool: PgPreflightQueryClient;
  try {
    const profile = toConnectionProfile(cfg);
    if (profile.backend !== 'postgres') {
      out.error = `PostgreSQL preflight requires backend="postgres" (received "${profile.backend}").`;
      return out;
    }
    pool = opts?.pool ?? getSharedPostgresPool(profile.postgresUrl, { env });
  } catch (err) {
    out.error = classifyPostgresPreflightError(err, cfg);
    return out;
  }

  try {
    const verRes = await pool.query<{ ver_num: number | string; ver_str: string }>(
      `SELECT current_setting('server_version_num')::int AS ver_num,
              current_setting('server_version') AS ver_str`
    );
    const verRow = verRes.rows[0];
    const verNum = Number(verRow?.ver_num ?? 0);
    const verStr = String(verRow?.ver_str ?? 'unknown');
    out.instanceExists = true;

    if (!Number.isFinite(verNum) || verNum < MIN_PG_SERVER_VERSION_NUM) {
      out.error =
        `PostgreSQL 18 or newer is required (connected server reported PostgreSQL ${redactPostgresUrl(verStr)}). ` +
        'Upgrade the PostgreSQL instance to version 18+.';
      return out;
    }

    if (targetSchema && quotedSchema) {
      // `to_regnamespace($1)` checks physical `pg_namespace` presence regardless
      // of role privileges (whereas `information_schema.schemata` hides schemas
      // the caller lacks privileges on!).
      const nsRes = await pool.query<{
        ns: string | null;
        has_usage: boolean | null;
      }>(
        `SELECT to_regnamespace($1)::text AS ns,
                CASE
                  WHEN to_regnamespace($1) IS NULL THEN NULL
                  ELSE has_schema_privilege(current_user, $1, 'USAGE')
                END AS has_usage`,
        [targetSchema]
      );
      const nsRow = nsRes.rows[0];
      const schemaExists = nsRow?.ns != null;
      out.databaseExists = schemaExists;

      if (schemaExists) {
        if (nsRow?.has_usage === false) {
          const permErr = Object.assign(
            new Error(`permission denied for schema "${targetSchema}"`),
            { code: '42501', sqlState: '42501' }
          );
          out.error = classifyPostgresPreflightError(permErr, cfg);
          return out;
        }

        if (isGraphSchema) {
          try {
            const metaRes = await pool.query<{ value: string }>(
              `SELECT value
               FROM ${quotedSchema}.project_metadata
               WHERE key = 'schema_version'
               LIMIT 1`
            );
            out.hasGraph = metaRes.rows.length > 0 && metaRes.rows[0]?.value != null;
          } catch (metaErr) {
            if (isPgUndefinedTableError(metaErr)) {
              out.hasGraph = false;
            } else {
              out.error = classifyPostgresPreflightError(metaErr, cfg);
              return out;
            }
          }
        }
      }
    }

    out.ok = true;
    return out;
  } catch (err) {
    out.error = classifyPostgresPreflightError(err, cfg);
    return out;
  }
}

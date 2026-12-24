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
 *   3. Checks whether the target per-repo graph schema (`cg-<slug>`) already
 *      exists and holds a stamped `project_metadata.schema_version` row.
 *   4. Classifies PostgreSQL `SQLSTATE` and socket errors into redacted,
 *      actionable operator guidance without ever leaking credentials.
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
  quotePgSchema,
  redactPostgresError,
  redactPostgresUrl,
} from './pg-ident';
import { getSharedPostgresPool, type QueryResultRow } from './pg-pool';
import { classifyPostgresGrpcCode, isPgUndefinedTableError } from './postgres-graph-store';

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

/**
 * Return an actionable, credential-redacted remediation hint when `err` is a
 * PostgreSQL authentication or `SPANNERCG_POSTGRES_PASSWORD_CMD` token failure,
 * or `null` when `err` is not a PostgreSQL auth failure.
 */
export function postgresAuthErrorHint(err: unknown): string | null {
  if (!err || (typeof err !== 'object' && typeof err !== 'string')) return null;
  const rawCode =
    typeof err === 'object' ? (err as { code?: unknown }).code : undefined;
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

  if (
    rawCode === '28P01' ||
    rawCode === '28000' ||
    /password authentication failed for user|PAM authentication failed/i.test(cleanMsg)
  ) {
    return (
      'PostgreSQL authentication failed. Verify the username and password in SPANNERCG_POSTGRES_URL / PGPASSWORD ' +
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
  const authHint = postgresAuthErrorHint(err);
  if (authHint) return authHint;

  const redacted = redactPostgresError(err);
  const rawCode =
    (redacted as { code?: unknown }).code ??
    (err && typeof err === 'object' ? (err as { code?: unknown }).code : undefined);
  const grpcCode =
    (err && typeof err === 'object' ? (err as { grpcCode?: number }).grpcCode : undefined) ??
    classifyPostgresGrpcCode(rawCode);
  const label = cfg ? formatSpannerBackendLabel(cfg) : 'postgres';

  if (err instanceof SpannerConfigError) {
    return `PostgreSQL configuration error: ${redacted.message}`;
  }

  if (rawCode === '3D000') {
    return (
      `PostgreSQL database on ${label} does not exist (${redacted.message}). ` +
      'Create the target database first (for example `CREATE DATABASE spannercg;`), then retry.'
    );
  }

  if (rawCode === '42501' || grpcCode === 7) {
    return (
      `Insufficient PostgreSQL privileges on ${label} (${redacted.message}). ` +
      'Writers require `GRANT CONNECT, CREATE ON DATABASE <db> TO <role>`; read-only attached users require schema USAGE and table read privileges.'
    );
  }

  if (rawCode === '57014' || rawCode === 'ETIMEDOUT' || grpcCode === 4) {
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
 * floor, and target graph schema presence). Never throws — failures land in `.error`.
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

    const dbSchema = typeof cfg.database === 'string' ? cfg.database.trim() : '';
    if (dbSchema && PG_GRAPH_SCHEMA_RE.test(dbSchema)) {
      const schemaRes = await pool.query<{ one: number }>(
        `SELECT 1 AS one
         FROM information_schema.schemata
         WHERE schema_name = $1
         LIMIT 1`,
        [dbSchema]
      );
      const schemaExists = schemaRes.rows.length > 0;
      out.databaseExists = schemaExists;

      if (schemaExists) {
        const quotedSchema = quotePgSchema(dbSchema);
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

    out.ok = true;
    return out;
  } catch (err) {
    out.error = classifyPostgresPreflightError(err, cfg);
    return out;
  }
}

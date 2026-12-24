/**
 * PostgreSQL Per-Repo Graph Data-Plane Store (`src/backends/postgres/postgres-graph-store.ts`).
 *
 * Implements 100% of `SpannerStore`'s public surface (`PublicSurface<SpannerStore>`)
 * against vanilla PostgreSQL 18-19+ (including AWS RDS / Aurora and transaction-mode
 * PgBouncer / AWS RDS Proxy):
 *   - Schema-per-repo tenancy (`"cg-<slug>"`) sharing one process-wide `pg.Pool`.
 *   - Zero session-pinned `search_path` or session advisory locks (`REQ-AWS-02`).
 *   - Transaction-scoped `pg_advisory_xact_lock` serializing concurrent DDL
 *     bootstraps and missing-row `casMetadata` / `stampMetadataAtomic` fences.
 *   - Columnar `UNNEST(...)` bulk writes (`<= 22` bind parameters regardless of
 *     row count), dual row-count + UTF-8 byte-budget chunking (`<= 32 MiB`),
 *     deterministic `COLLATE "C"` primary-key row ordering + bounded jittered
 *     retry on `40P01`/`40001` (`REQ-PAR-05`).
 *   - Canonical `(kind, other_endpoint, line_key, col_key)` byte-order (`COLLATE "C"`)
 *     edge queries (`REQ-PAR-04`).
 *   - Default exact-parity `SearchShim` (`node:sqlite` FTS5) + server-side
 *     `search_tsv` (`ts_rank_cd`) & `idx_nodes_name_trgm`-accelerated
 *     `name_lower LIKE ... ESCAPE '\'` fallback when `SPANNERCG_NO_SEARCH_SHIM=1`.
 */

import { createHash } from 'node:crypto';
import {
  type Edge,
  type EdgeKind,
  type FileRecord,
  type GraphStats,
  type Language,
  type Node,
  type NodeKind,
  type SearchOptions,
  type SearchResult,
  type UnresolvedReference,
} from '../../types';
import { SpannerConfigError, toConnectionProfile } from '../../db/connection-profile';
import type { GraphStore } from '../../db/driver';
import { isLowValueFile } from '../../db/queries';
import { SearchShim, type ShimNodeRow } from '../../db/search-shim';
import type { SpannerStore, SpannerStoreOptions } from '../../db/spanner-store';
import { SpannerBackendError } from '../../errors';
import { splitIdentifierSegments } from '../../search/identifier-segments';
import { boundedEditDistance, parseQuery } from '../../search/query-parser';
import { kindBonus, nameMatchBonus, scorePathRelevance } from '../../search/query-utils';
import {
  PG_GRAPH_SCHEMA_RE,
  clampIndexedString,
  quotePgSchema,
  redactPostgresError,
  redactPostgresUrl,
  renderPostgresGraphDdl,
  stripNullBytes,
  stripNullBytesNullable,
} from './pg-ident';
import {
  getSharedPostgresPool,
  withPgTransaction,
  type PgTransactionClient,
  type Pool,
  type QueryResultRow,
} from './pg-pool';
import { POSTGRES_TYPE_CONFORMANCE_VERIFIED, type PublicSurface } from './type-conformance';

void POSTGRES_TYPE_CONFORMANCE_VERIFIED;

/** Advisory xact lock namespace IDs (`0x73706367` = "spcg"). */
const PG_DDL_LOCK_NAMESPACE = 1936748359;
const PG_META_CAS_LOCK_NAMESPACE = 1936748360;

export const WRITE_ROW_CHUNK = 5_000;
const VOCAB_ROW_CHUNK = 10_000;
const DELETE_PATH_CHUNK = 1_000;
const STREAM_KEY_CHUNK = 2_000;
const STREAM_BATCH_ROWS = 2_000;

export const DEFAULT_PG_UNNEST_BYTE_BUDGET = 32 * 1024 * 1024;
export const DEFAULT_PG_GQL_TIMEOUT_MS = 30_000;
const DEFAULT_PG_TRANSIENT_MAX_ATTEMPTS = 5;

interface PgNodeRow extends QueryResultRow {
  id: string;
  kind: string;
  name: string;
  qualified_name: string;
  file_path: string;
  language: string;
  start_line: number;
  end_line: number;
  start_column: number;
  end_column: number;
  docstring: string | null;
  signature: string | null;
  visibility: string | null;
  is_exported: boolean | null;
  is_async: boolean | null;
  is_static: boolean | null;
  is_abstract: boolean | null;
  decorators: string | null;
  type_parameters: string | null;
  return_type: string | null;
  file_seq: number;
  updated_at: number;
}

interface PgEdgeRow extends QueryResultRow {
  source: string;
  target: string;
  kind: string;
  line: number | null;
  col: number | null;
  provenance: string | null;
  metadata: string | null;
}

interface PgFileRow extends QueryResultRow {
  path: string;
  content_hash: string;
  scip_doc_hash?: string | null;
  extractor_version?: string | null;
  language: string;
  size: number;
  modified_at: number;
  indexed_at: number;
  node_count: number | null;
  errors: string | null;
}

interface PgNodeWriteRow {
  id: string;
  kind: string;
  name: string;
  qualified_name: string;
  file_path: string;
  language: string;
  start_line: number;
  end_line: number;
  start_column: number;
  end_column: number;
  docstring: string | null;
  signature: string | null;
  visibility: string | null;
  is_exported: boolean;
  is_async: boolean;
  is_static: boolean;
  is_abstract: boolean;
  decorators: string | null;
  type_parameters: string | null;
  return_type: string | null;
  file_seq: number;
  updated_at: number;
}

interface PgEdgeWriteRow {
  id: string;
  target: string;
  kind: string;
  line_key: number;
  col_key: number;
  line: number | null;
  col: number | null;
  provenance: string | null;
  metadata: string | null;
  source_file_path: string;
}

interface PgRefWriteRow {
  ref_id: string;
  seq: number;
  from_node_id: string;
  reference_name: string;
  reference_kind: string;
  line: number;
  col: number;
  candidates: string | null;
  file_path: string;
  language: string;
  status: string;
  name_tail: string;
}

interface PgFileWriteRow {
  path: string;
  content_hash: string;
  scip_doc_hash: string | null;
  extractor_version: string | null;
  language: string;
  size: number;
  modified_at: number;
  indexed_at: number;
  node_count: number;
  errors: string | null;
}

function safeJsonParse<T>(text: string, fallback: T): T {
  try {
    return JSON.parse(text) as T;
  } catch {
    return fallback;
  }
}

function stringifyPgJson(value: unknown): string {
  return stripNullBytes(
    JSON.stringify(value, (_k, v) => (typeof v === 'string' ? stripNullBytes(v) : v))
  );
}

/**
 * Compare two strings in exact UTF-8 byte order (`COLLATE "C"`).
 *
 * Uses a zero-allocation UTF-16 loop for BMP characters below `0xD800` (where
 * UTF-16 code-unit order is mathematically identical to UTF-8 byte order) and
 * falls back to `Buffer.compare` only when surrogates or `0xE000..0xFFFF`
 * characters appear.
 */
export function comparePgCCollation(a: string, b: string): number {
  if (a === b) return 0;
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca === cb) continue;
    if (ca < 0xd800 && cb < 0xd800) {
      return ca < cb ? -1 : 1;
    }
    return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  }
  return a.length < b.length ? -1 : 1;
}

function compareEdgeWriteRowsByPk(a: PgEdgeWriteRow, b: PgEdgeWriteRow): number {
  return (
    comparePgCCollation(a.id, b.id) ||
    comparePgCCollation(a.target, b.target) ||
    comparePgCCollation(a.kind, b.kind) ||
    a.line_key - b.line_key ||
    a.col_key - b.col_key
  );
}

/**
 * Resolve per-`UNNEST` UTF-8 byte ceiling (default `32 MiB`, overrideable via
 * `SPANNERCG_PG_UNNEST_MAX_BYTES`).
 */
export function resolvePgUnnestByteBudget(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.SPANNERCG_PG_UNNEST_MAX_BYTES?.trim();
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.trunc(parsed);
    }
  }
  return DEFAULT_PG_UNNEST_BYTE_BUDGET;
}

/**
 * Resolve transaction-local `statement_timeout` (ms) for bounded server-side
 * graph closure / flow-witness traversals.
 */
export function resolvePgGqlTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.SPANNERCG_PG_GQL_TIMEOUT_MS?.trim();
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed >= 100) {
      return Math.trunc(parsed);
    }
  }
  return DEFAULT_PG_GQL_TIMEOUT_MS;
}

/**
 * Partition `rows` into chunks bounded by BOTH `maxRows` AND `maxBytes`
 * cumulative UTF-8 payload size. Always emits at least 1 row per chunk so a
 * single large row never stalls progress.
 */
export function chunkRowsByByteBudget<T>(
  rows: readonly T[],
  maxRows: number,
  maxBytes: number,
  estimateRowBytes: (row: T) => number
): T[][] {
  if (rows.length === 0) return [];
  const rowCap = Math.max(1, Math.trunc(maxRows));
  const byteCap = Math.max(1, Math.trunc(maxBytes));
  const chunks: T[][] = [];
  let current: T[] = [];
  let currentBytes = 0;

  for (const row of rows) {
    const est = Math.max(1, estimateRowBytes(row));
    if (current.length > 0 && (current.length >= rowCap || currentBytes + est > byteCap)) {
      chunks.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(row);
    currentBytes += est;
  }
  if (current.length > 0) {
    chunks.push(current);
  }
  return chunks;
}

function byteLenNullable(s: string | null | undefined): number {
  return s ? Buffer.byteLength(s, 'utf8') : 0;
}

function estimateNodeWriteRowBytes(r: PgNodeWriteRow): number {
  return (
    128 +
    Buffer.byteLength(r.id, 'utf8') +
    Buffer.byteLength(r.kind, 'utf8') +
    Buffer.byteLength(r.name, 'utf8') +
    Buffer.byteLength(r.qualified_name, 'utf8') +
    Buffer.byteLength(r.file_path, 'utf8') +
    Buffer.byteLength(r.language, 'utf8') +
    byteLenNullable(r.docstring) +
    byteLenNullable(r.signature) +
    byteLenNullable(r.visibility) +
    byteLenNullable(r.decorators) +
    byteLenNullable(r.type_parameters) +
    byteLenNullable(r.return_type)
  );
}

function estimateEdgeWriteRowBytes(r: PgEdgeWriteRow): number {
  return (
    96 +
    Buffer.byteLength(r.id, 'utf8') +
    Buffer.byteLength(r.target, 'utf8') +
    Buffer.byteLength(r.kind, 'utf8') +
    byteLenNullable(r.provenance) +
    byteLenNullable(r.metadata) +
    Buffer.byteLength(r.source_file_path, 'utf8')
  );
}

function estimateRefWriteRowBytes(r: PgRefWriteRow): number {
  return (
    96 +
    Buffer.byteLength(r.ref_id, 'utf8') +
    Buffer.byteLength(r.from_node_id, 'utf8') +
    Buffer.byteLength(r.reference_name, 'utf8') +
    Buffer.byteLength(r.reference_kind, 'utf8') +
    byteLenNullable(r.candidates) +
    Buffer.byteLength(r.file_path, 'utf8') +
    Buffer.byteLength(r.language, 'utf8') +
    Buffer.byteLength(r.status, 'utf8') +
    Buffer.byteLength(r.name_tail, 'utf8')
  );
}

function estimateFileWriteRowBytes(r: PgFileWriteRow): number {
  return (
    96 +
    Buffer.byteLength(r.path, 'utf8') +
    Buffer.byteLength(r.content_hash, 'utf8') +
    byteLenNullable(r.scip_doc_hash) +
    byteLenNullable(r.extractor_version) +
    Buffer.byteLength(r.language, 'utf8') +
    byteLenNullable(r.errors)
  );
}

/**
 * Extract a PostgreSQL `SQLSTATE` or Node socket string code from either raw
 * `pg` errors (`.code`) or wrapped `SpannerBackendError` instances (`.sqlState`,
 * where `.code` holds the numeric gRPC status code).
 */
export function extractPgSqlState(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const sqlState = (err as { sqlState?: unknown }).sqlState;
  if (typeof sqlState === 'string' && sqlState) return sqlState;
  const code = (err as { code?: unknown }).code;
  if (typeof code === 'string' && code) return code;
  return undefined;
}

/**
 * True when `err` is a transient PostgreSQL `40P01` (`deadlock_detected`) or
 * `40001` (`serialization_failure`) conflict eligible for transaction retry.
 */
export function isTransientPgConflict(err: unknown): boolean {
  const code = extractPgSqlState(err);
  return code === '40P01' || code === '40001';
}

/**
 * True ONLY when `err` carries PostgreSQL `SQLSTATE 42P01` (`undefined_table`).
 * Prevents over-broad regex swallows from masking `42501` permission or `23503`
 * foreign-key errors on `file_contents`.
 */
export function isPgUndefinedTableError(err: unknown): boolean {
  return extractPgSqlState(err) === '42P01';
}

/**
 * Execute an idempotent PostgreSQL write unit with bounded jittered exponential
 * backoff on transient `40P01` / `40001` serialization/deadlock conflicts.
 */
export async function withPgTransientRetry<T>(
  fn: () => Promise<T>,
  opts?: { maxAttempts?: number; baseDelayMs?: number }
): Promise<T> {
  const maxAttempts = Math.max(1, Math.trunc(opts?.maxAttempts ?? DEFAULT_PG_TRANSIENT_MAX_ATTEMPTS));
  const baseDelayMs = Math.max(1, Math.trunc(opts?.baseDelayMs ?? 10));

  for (let attempt = 1; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      if (attempt >= maxAttempts || !isTransientPgConflict(err)) {
        throw err;
      }
      const jittered = Math.max(
        1,
        Math.round(baseDelayMs * 2 ** (attempt - 1) * (0.5 + Math.random()))
      );
      await new Promise<void>((resolve) => setTimeout(resolve, jittered));
    }
  }
}

/**
 * Escape `\`, `%`, and `_` in user-supplied `LIKE` / `ILIKE` literal substrings
 * for use with `ESCAPE '\'` so wildcards never over-match and trailing `\` never
 * raises PostgreSQL `SQLSTATE 22025`.
 */
export function escapePgLike(raw: string): string {
  return stripNullBytes(raw).replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

/**
 * Extract the last dotted identifier segment for `markRefsFailedByIds`,
 * matching `SpannerStore.markRefsFailedByIds` (`referenceName.split('.').pop()`).
 */
export function extractPgReferenceNameTail(referenceName: string): string {
  return referenceName.split('.').pop() ?? referenceName;
}

/**
 * Map PostgreSQL `SQLSTATE` / Node socket error codes onto gRPC status codes
 * expected by `openOrCreateSpannerStore`, `executeDropRepo`, and MCP outage
 * classification (`5` = `NOT_FOUND`, `6` = `ALREADY_EXISTS`, `7` = `PERMISSION_DENIED`,
 * `16` = `UNAUTHENTICATED`, `4` = `DEADLINE_EXCEEDED`, `10` = `ABORTED`, `14` = `UNAVAILABLE`).
 */
export function classifyPostgresGrpcCode(code: unknown): number | undefined {
  if (typeof code === 'number') return code;
  if (typeof code !== 'string' || !code) return undefined;
  switch (code) {
    case '42P01': // undefined_table (schema or table not created yet / dropped)
    case '3F000': // invalid_schema_name
      return 5; // NOT_FOUND
    case '23505': // unique_violation
    case '42P06': // duplicate_schema
    case '42P07': // duplicate_table
      return 6; // ALREADY_EXISTS
    case '42501': // insufficient_privilege
      return 7; // PERMISSION_DENIED
    case '28P01': // invalid_password
    case '28000': // invalid_authorization_specification (RDS IAM)
      return 16; // UNAUTHENTICATED
    case '57014': // query_canceled / statement_timeout
    case 'ETIMEDOUT':
      return 4; // DEADLINE_EXCEEDED
    case '40001': // serialization_failure
    case '40P01': // deadlock_detected
      return 10; // ABORTED
    case '53300': // too_many_connections
    case '57P01': // admin_shutdown
    case '57P02': // crash_shutdown
    case '57P03': // cannot_connect_now
    case '08000':
    case '08001':
    case '08003':
    case '08004':
    case '08006':
    case 'ECONNREFUSED':
    case 'ECONNRESET':
    case 'EPIPE':
    case 'ENOTFOUND':
    case 'EHOSTUNREACH':
    case 'ENETUNREACH':
      return 14; // UNAVAILABLE
    default:
      return undefined;
  }
}

/**
 * Scrub any embedded PostgreSQL credentials and wrap failures in
 * {@link SpannerBackendError} with numeric gRPC status on BOTH `grpcCode` and
 * `code` (matching `@google-cloud/spanner` for upstream callers like
 * `probeRegistry()`) plus the PostgreSQL `SQLSTATE` / socket code on `sqlState`.
 */
export function asPostgresBackendError(err: unknown): SpannerBackendError {
  if (err instanceof SpannerBackendError) {
    const cleanMsg = redactPostgresUrl(err.message);
    const sqlState = extractPgSqlState(err);
    const existingNumCode =
      typeof (err as unknown as { code?: unknown }).code === 'number'
        ? (err as unknown as { code: number }).code
        : undefined;
    const grpcCode = err.grpcCode ?? existingNumCode ?? classifyPostgresGrpcCode(sqlState);
    const hasExtraProps =
      ('cause' in err && err.cause !== undefined) ||
      Array.isArray((err as unknown as { errors?: unknown }).errors);

    if (
      !hasExtraProps &&
      cleanMsg === err.message &&
      err.grpcCode === grpcCode &&
      (grpcCode === undefined || (err as { code?: unknown }).code === grpcCode) &&
      (!sqlState || (err as { sqlState?: unknown }).sqlState === sqlState)
    ) {
      if (typeof err.stack === 'string') {
        err.stack = redactPostgresUrl(err.stack);
      }
      return err;
    }

    const redactedSelf = redactPostgresError(err);
    const recloned = new SpannerBackendError(cleanMsg, grpcCode);
    if (typeof redactedSelf.stack === 'string') {
      recloned.stack = redactedSelf.stack;
    }
    if (grpcCode !== undefined) {
      Object.assign(recloned, { code: grpcCode });
    }
    if (sqlState) {
      Object.assign(recloned, { sqlState });
    }
    if ('cause' in redactedSelf && redactedSelf.cause !== undefined) {
      Object.assign(recloned, { cause: redactedSelf.cause });
    }
    if (Array.isArray((redactedSelf as unknown as { errors?: unknown }).errors)) {
      Object.assign(recloned, {
        errors: (redactedSelf as unknown as { errors: Error[] }).errors,
      });
    }
    return recloned;
  }

  const redacted = redactPostgresError(err);
  const sqlState = extractPgSqlState(redacted) ?? extractPgSqlState(err);
  const rawNumCode =
    err && typeof err === 'object' && typeof (err as { code?: unknown }).code === 'number'
      ? (err as { code: number }).code
      : undefined;
  const grpcCode = rawNumCode ?? classifyPostgresGrpcCode(sqlState);
  const finalMsg =
    sqlState === '42501' &&
    !/insufficient PostgreSQL privileges|GRANT CONNECT|GRANT USAGE/i.test(redacted.message)
      ? redacted.message +
        ' (insufficient PostgreSQL privileges: read-only attached engineers require GRANT USAGE ON SCHEMA "<schema>" TO <role> and GRANT ' +
        'SELECT ON ALL TABLES IN SCHEMA "<schema>" TO <role>; write/admin operations require GRANT CONNECT, CREATE ON DATABASE <db> TO <role> and schema write/owner access)'
      : redacted.message;
  const wrapped = new SpannerBackendError(finalMsg, grpcCode);
  if (typeof redacted.stack === 'string') {
    wrapped.stack = redacted.stack;
  }
  if (grpcCode !== undefined) {
    Object.assign(wrapped, { code: grpcCode });
  }
  if (sqlState) {
    Object.assign(wrapped, { sqlState });
  }
  if ('cause' in redacted && redacted.cause !== undefined) {
    Object.assign(wrapped, { cause: redacted.cause });
  }
  if (Array.isArray((redacted as unknown as { errors?: unknown }).errors)) {
    Object.assign(wrapped, {
      errors: (redacted as unknown as { errors: Error[] }).errors,
    });
  }
  return wrapped;
}

function rowToNode(row: PgNodeRow): Node {
  return {
    id: row.id,
    kind: row.kind as NodeKind,
    name: row.name,
    qualifiedName: row.qualified_name,
    filePath: row.file_path,
    language: row.language as Language,
    startLine: Number(row.start_line),
    endLine: Number(row.end_line),
    startColumn: Number(row.start_column),
    endColumn: Number(row.end_column),
    docstring: row.docstring ?? undefined,
    signature: row.signature ?? undefined,
    visibility: row.visibility as Node['visibility'],
    isExported: row.is_exported === true,
    isAsync: row.is_async === true,
    isStatic: row.is_static === true,
    isAbstract: row.is_abstract === true,
    decorators: row.decorators ? safeJsonParse(row.decorators, undefined) : undefined,
    typeParameters: row.type_parameters ? safeJsonParse(row.type_parameters, undefined) : undefined,
    returnType: row.return_type ?? undefined,
    updatedAt: Number(row.updated_at),
  };
}

function rowToEdge(row: PgEdgeRow): Edge {
  return {
    source: row.source,
    target: row.target,
    kind: row.kind as EdgeKind,
    metadata: row.metadata ? safeJsonParse(row.metadata, undefined) : undefined,
    line: row.line == null ? undefined : Number(row.line),
    column: row.col == null ? undefined : Number(row.col),
    provenance: (row.provenance ?? undefined) as Edge['provenance'],
  };
}

function rowToFileRecord(row: PgFileRow): FileRecord {
  return {
    path: row.path,
    contentHash: row.content_hash,
    language: row.language as Language,
    size: Number(row.size),
    modifiedAt: Number(row.modified_at),
    indexedAt: Number(row.indexed_at),
    nodeCount: row.node_count == null ? 0 : Number(row.node_count),
    errors: row.errors ? safeJsonParse(row.errors, undefined) : undefined,
    scipDocHash: row.scip_doc_hash ?? undefined,
    extractorVersion: row.extractor_version ?? undefined,
  };
}

function validateGraphSchemaName(database: string): { schemaName: string; quotedSchema: string } {
  const trimmed = typeof database === 'string' ? database.trim() : '';
  if (!PG_GRAPH_SCHEMA_RE.test(trimmed)) {
    throw new SpannerConfigError(
      `Invalid PostgreSQL graph schema identifier "${String(database)}": expected "cg-<lowercase-alnum-hyphen>".`
    );
  }
  return { schemaName: trimmed, quotedSchema: quotePgSchema(trimmed) };
}

export class PostgresGraphStore implements GraphStore, PublicSurface<SpannerStore> {
  closurePrefetchUnprofitable = false;

  private refSeq = 0;
  private projectNameTokens: Set<string> = new Set();
  private statsCache: Promise<GraphStats> | null = null;
  private dominantCache: Promise<{
    filePath: string;
    edgeCount: number;
    nextEdgeCount: number;
  } | null> | null = null;
  private searchShimPromise: Promise<SearchShim | null> | null = null;
  private namesCache: string[] | null = null;
  private namesCacheInFlight: Promise<string[]> | null = null;
  private closed = false;

  constructor(
    private readonly pool: Pool,
    readonly schemaName: string,
    private readonly quotedSchema: string
  ) {}

  static open(opts: SpannerStoreOptions): PostgresGraphStore {
    const profile = toConnectionProfile(opts);
    if (profile.backend !== 'postgres') {
      throw new SpannerConfigError(
        `PostgresGraphStore requires backend: "postgres" (received "${profile.backend}").`
      );
    }
    const { schemaName, quotedSchema } = validateGraphSchemaName(opts.database);
    const pool = getSharedPostgresPool(profile.postgresUrl);
    return new PostgresGraphStore(pool, schemaName, quotedSchema);
  }

  static async create(opts: SpannerStoreOptions): Promise<PostgresGraphStore> {
    const store = PostgresGraphStore.open(opts);
    await store.bootstrapSchema();
    return store;
  }

  private async bootstrapSchema(): Promise<void> {
    this.assertOpen();
    const quotedSchema = this.quotedSchema;
    const statements = renderPostgresGraphDdl(this.schemaName);
    try {
      await withPgTransaction(this.pool, async (tx) => {
        // Serialize concurrent multi-worker DDL creation for the same repo schema
        // via a transaction-scoped advisory lock (PgBouncer transaction-mode safe).
        await tx.query('SELECT pg_advisory_xact_lock($1::int, hashtext($2::text))', [
          PG_DDL_LOCK_NAMESPACE,
          this.schemaName,
        ]);

        // Optional built-in `pg_trgm` extension: wrap inside a SAVEPOINT so a
        // 42501 insufficient_privilege error under non-superuser AWS RDS roles
        // rolls back cleanly to the savepoint without aborting the DDL transaction!
        await tx.query('SAVEPOINT sp_trgm');
        try {
          await tx.query('CREATE EXTENSION IF NOT EXISTS pg_trgm');
          await tx.query('RELEASE SAVEPOINT sp_trgm');
        } catch {
          await tx.query('ROLLBACK TO SAVEPOINT sp_trgm');
          await tx.query('RELEASE SAVEPOINT sp_trgm');
        }

        await tx.query(`CREATE SCHEMA IF NOT EXISTS ${quotedSchema}`);
        for (const stmt of statements) {
          await tx.query(stmt);
        }

        // Create optional `gin_trgm_ops` indexes on `name_lower` and
        // `lower(qualified_name)` inside a SAVEPOINT so both `OR` arms of
        // `(name_lower LIKE $3 ESCAPE '\' OR lower(qualified_name) LIKE $3 ESCAPE '\')`
        // run via GIN trigram bitmap scans whenever `pg_trgm` is installed.
        await tx.query('SAVEPOINT sp_trgm_idx');
        try {
          await tx.query(
            `CREATE INDEX IF NOT EXISTS idx_nodes_name_trgm
             ON ${quotedSchema}.nodes USING GIN (name_lower gin_trgm_ops)`
          );
          await tx.query(
            `CREATE INDEX IF NOT EXISTS idx_nodes_qname_trgm
             ON ${quotedSchema}.nodes USING GIN (lower(qualified_name) gin_trgm_ops)`
          );
          await tx.query('RELEASE SAVEPOINT sp_trgm_idx');
        } catch {
          await tx.query('ROLLBACK TO SAVEPOINT sp_trgm_idx');
          await tx.query('RELEASE SAVEPOINT sp_trgm_idx');
        }

        await tx.query(
          `INSERT INTO ${quotedSchema}.schema_versions (version, applied_at, description)
           VALUES (1, $1, 'PostgreSQL per-repo graph schema v1')
           ON CONFLICT (version) DO NOTHING`,
          [Date.now()]
        );
      });
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new SpannerBackendError(`PostgresGraphStore (${this.schemaName}) is closed.`);
    }
  }

  private async q<T extends QueryResultRow>(sql: string, values?: unknown[]): Promise<T[]> {
    this.assertOpen();
    try {
      const res = await this.pool.query<T>(sql, values);
      return res.rows;
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  private invalidateCaches(): void {
    this.namesCache = null;
    this.namesCacheInFlight = null;
    this.statsCache = null;
    this.dominantCache = null;
    this.dropSearchShim();
  }

  private invalidateMetadataCacheKey(key: string): void {
    if (key === 'agg_graph_stats') {
      this.statsCache = null;
    } else if (key === 'agg_dominant_file') {
      this.dominantCache = null;
    } else if (key === 'agg_file_order') {
      this.dropSearchShim();
    }
  }

  // ===========================================================================
  // SearchShim lifecycle & project name tokens
  // ===========================================================================

  startSearchShim(): void {
    if (this.closed) return;
    if (process.env.SPANNERCG_NO_SEARCH_SHIM === '1') return;
    if (this.searchShimPromise) return;

    this.searchShimPromise = (async (): Promise<SearchShim | null> => {
      try {
        const [rows, orderRaw] = await Promise.all([
          this.q<ShimNodeRow & QueryResultRow>(
            `SELECT id, kind, name, qualified_name, file_path, language,
                    start_line, end_line, start_column, end_column,
                    docstring, signature, visibility,
                    is_exported, is_async, is_static, is_abstract,
                    decorators, type_parameters, return_type, file_seq, updated_at
             FROM ${this.quotedSchema}.nodes`
          ),
          this.getMetadata('agg_file_order').catch(() => null),
        ]);
        let fileOrder: string[] | null = null;
        if (orderRaw) {
          try {
            fileOrder = JSON.parse(orderRaw) as string[];
          } catch {
            fileOrder = null;
          }
        }
        const shim = SearchShim.build(rows, fileOrder);
        shim.setProjectNameTokens(this.projectNameTokens);
        if (this.closed) {
          shim.close();
          return null;
        }
        return shim;
      } catch (e) {
        console.error(
          '[SpannerCG] Search-index build FAILED — falling back to PostgreSQL server-side search. Reason: ' +
            redactPostgresUrl(e instanceof Error ? e.message : String(e))
        );
        return null;
      }
    })();
  }

  private shimQB(): Promise<SearchShim | null> {
    if (process.env.SPANNERCG_NO_SEARCH_SHIM === '1') {
      return Promise.resolve(null);
    }
    this.startSearchShim();
    return this.searchShimPromise ?? Promise.resolve(null);
  }

  async hasSearchShim(): Promise<boolean> {
    return (await this.shimQB()) !== null;
  }

  private dropSearchShim(): void {
    const p = this.searchShimPromise;
    this.searchShimPromise = null;
    p?.then((s) => s?.close()).catch(() => undefined);
  }

  setProjectNameTokens(tokens: Set<string>): void {
    this.projectNameTokens = tokens;
    this.searchShimPromise?.then((s) => s?.setProjectNameTokens(tokens)).catch(() => undefined);
  }

  getProjectNameTokens(): Set<string> {
    return this.projectNameTokens;
  }

  // ===========================================================================
  // Store lifecycle
  // ===========================================================================

  async dropDatabase(): Promise<void> {
    this.assertOpen();
    this.invalidateCaches();
    try {
      await this.pool.query(`DROP SCHEMA IF EXISTS ${this.quotedSchema} CASCADE`);
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async addSplitPoints(_table: string, keys: string[][]): Promise<number> {
    this.assertOpen();
    void keys;
    return 0;
  }

  async close(): Promise<void> {
    this.closed = true;
    this.invalidateCaches();
  }

  // ===========================================================================
  // Streaming hydration reads
  // ===========================================================================

  private async streamByKeys<TRow extends QueryResultRow, TOut>(
    keys: readonly string[],
    queryChunk: (keySlice: string[]) => Promise<TRow[]>,
    convert: (row: TRow) => TOut,
    onBatch: (items: TOut[]) => void
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    this.assertOpen();
    if (keys.length === 0) return { rows: 0, firstRowMs: 0, procMs: 0 };

    const uniqueKeys = [...new Set(keys.map(stripNullBytes))];
    const t0 = Date.now();
    let firstRowMs = -1;
    let procMs = 0;
    let totalRows = 0;

    for (let i = 0; i < uniqueKeys.length; i += STREAM_KEY_CHUNK) {
      const keySlice = uniqueKeys.slice(i, i + STREAM_KEY_CHUNK);
      const rows = await queryChunk(keySlice);
      if (rows.length > 0 && firstRowMs < 0) {
        firstRowMs = Date.now() - t0;
      }
      for (let j = 0; j < rows.length; j += STREAM_BATCH_ROWS) {
        const batchRows = rows.slice(j, j + STREAM_BATCH_ROWS);
        totalRows += batchRows.length;
        const p0 = Date.now();
        onBatch(batchRows.map(convert));
        procMs += Date.now() - p0;
      }
    }

    return {
      rows: totalRows,
      firstRowMs: firstRowMs < 0 ? 0 : firstRowMs,
      procMs,
    };
  }

  streamNodesByNames(
    names: string[],
    onBatch: (nodes: Node[]) => void
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    return this.streamByKeys(
      names,
      (slice) =>
        this.q<PgNodeRow>(
          `SELECT id, kind, name, qualified_name, file_path, language,
                  start_line, end_line, start_column, end_column,
                  docstring, signature, visibility,
                  is_exported, is_async, is_static, is_abstract,
                  decorators, type_parameters, return_type, file_seq, updated_at
           FROM ${this.quotedSchema}.nodes
           WHERE name = ANY($1::text[])`,
          [slice]
        ),
      rowToNode,
      onBatch
    );
  }

  streamNodesByFilePaths(
    paths: string[],
    onBatch: (nodes: Node[]) => void
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    return this.streamByKeys(
      paths,
      (slice) =>
        this.q<PgNodeRow>(
          `SELECT id, kind, name, qualified_name, file_path, language,
                  start_line, end_line, start_column, end_column,
                  docstring, signature, visibility,
                  is_exported, is_async, is_static, is_abstract,
                  decorators, type_parameters, return_type, file_seq, updated_at
           FROM ${this.quotedSchema}.nodes
           WHERE file_path = ANY($1::text[])`,
          [slice]
        ),
      rowToNode,
      onBatch
    );
  }

  streamNodesByIds(
    ids: string[],
    onBatch: (nodes: Node[]) => void
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    return this.streamByKeys(
      ids,
      (slice) =>
        this.q<PgNodeRow>(
          `SELECT id, kind, name, qualified_name, file_path, language,
                  start_line, end_line, start_column, end_column,
                  docstring, signature, visibility,
                  is_exported, is_async, is_static, is_abstract,
                  decorators, type_parameters, return_type, file_seq, updated_at
           FROM ${this.quotedSchema}.nodes
           WHERE id = ANY($1::text[])`,
          [slice]
        ),
      rowToNode,
      onBatch
    );
  }

  streamVerifiedOverridesBySourceIds(
    ids: string[],
    onBatch: (edges: Edge[]) => void
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    return this.streamByKeys(
      ids,
      (slice) =>
        this.q<PgEdgeRow>(
          `SELECT id AS source, target, kind, line, col, provenance, metadata
           FROM ${this.quotedSchema}.edges
           WHERE id = ANY($1::text[])
             AND kind = 'overrides'
             AND provenance = 'scip'`,
          [slice]
        ),
      rowToEdge,
      onBatch
    );
  }

  // ===========================================================================
  // Node lookups
  // ===========================================================================

  async getNodeById(id: string): Promise<Node | null> {
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE id = $1`,
      [stripNullBytes(id)]
    );
    return rows[0] ? rowToNode(rows[0]) : null;
  }

  async getNodesByIds(ids: readonly string[]): Promise<Map<string, Node>> {
    this.assertOpen();
    const out = new Map<string, Node>();
    if (ids.length === 0) return out;
    const uniqueIds = [...new Set(ids.map(stripNullBytes))];
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE id = ANY($1::text[])`,
      [uniqueIds]
    );
    const byId = new Map<string, Node>();
    for (const row of rows) {
      byId.set(row.id, rowToNode(row));
    }
    // Preserve requested-ids iteration order (cross-backend contract).
    for (const id of ids) {
      const cleanId = stripNullBytes(id);
      if (out.has(id)) continue;
      const n = byId.get(cleanId);
      if (n) out.set(id, n);
    }
    return out;
  }

  async getAllNodeIds(): Promise<string[]> {
    const rows = await this.q<{ id: string }>(`SELECT id FROM ${this.quotedSchema}.nodes`);
    return rows.map((r) => r.id);
  }

  async getNodesByFile(filePath: string): Promise<Node[]> {
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE file_path = $1
       ORDER BY start_line ASC, file_seq ASC`,
      [clampIndexedString(filePath, 2000)]
    );
    return rows.map(rowToNode);
  }

  async getNodesByKind(kind: NodeKind): Promise<Node[]> {
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE kind = $1`,
      [stripNullBytes(kind)]
    );
    return rows.map(rowToNode);
  }

  async getNodesByName(name: string): Promise<Node[]> {
    const clamped = clampIndexedString(name, 2000);
    const shim = await this.shimQB();
    if (shim) return shim.qb.getNodesByName(clamped);
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE name = $1`,
      [clamped]
    );
    return rows.map(rowToNode);
  }

  async getNodesByNames(names: string[]): Promise<Map<string, Node[]>> {
    this.assertOpen();
    const shim = await this.shimQB();
    if (shim) {
      return new Map(names.map((n) => [n, shim.qb.getNodesByName(clampIndexedString(n, 2000))]));
    }
    const out = new Map<string, Node[]>();
    for (const n of names) out.set(n, []);
    if (names.length === 0) return out;
    const uniqueNames = [...new Set(names.map((n) => clampIndexedString(n, 2000)))];
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE name = ANY($1::text[])`,
      [uniqueNames]
    );
    for (const row of rows) {
      out.get(row.name)?.push(rowToNode(row));
    }
    return out;
  }

  async getNodesByLowerNames(lowerNames: string[]): Promise<Map<string, Node[]>> {
    this.assertOpen();
    const shim = await this.shimQB();
    if (shim) {
      return new Map(
        lowerNames.map((n) => [
          n,
          shim.qb.getNodesByLowerName(clampIndexedString(n.toLowerCase(), 2000)),
        ])
      );
    }
    const out = new Map<string, Node[]>();
    for (const n of lowerNames) out.set(n, []);
    if (lowerNames.length === 0) return out;
    const uniqueNames = [
      ...new Set(lowerNames.map((n) => clampIndexedString(n.toLowerCase(), 2000))),
    ];
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE name_lower = ANY($1::text[])`,
      [uniqueNames]
    );
    for (const row of rows) {
      out.get(row.name.toLowerCase())?.push(rowToNode(row));
    }
    return out;
  }

  async getNodesByNamePrefix(prefix: string, limit = 20): Promise<Node[]> {
    const shim = await this.shimQB();
    if (shim) return shim.qb.getNodesByNamePrefix(stripNullBytes(prefix), limit);
    const pat = `${escapePgLike(prefix)}%`;
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE name LIKE $1 ESCAPE '\\'
       ORDER BY name ASC
       LIMIT $2::int`,
      [pat, Math.max(0, Math.trunc(limit))]
    );
    return rows.map(rowToNode);
  }

  async getNodesByLowerName(lowerName: string): Promise<Node[]> {
    const clamped = clampIndexedString(lowerName.toLowerCase(), 2000);
    const shim = await this.shimQB();
    if (shim) return shim.qb.getNodesByLowerName(clamped);
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE name_lower = $1`,
      [clamped]
    );
    return rows.map(rowToNode);
  }

  async getNodesByQualifiedNameExact(qualifiedName: string): Promise<Node[]> {
    const clamped = clampIndexedString(qualifiedName, 4000);
    const shim = await this.shimQB();
    if (shim) return shim.qb.getNodesByQualifiedNameExact(clamped);
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE left(qualified_name, 600) COLLATE "C" = left($1, 600) COLLATE "C"
         AND qualified_name = $1`,
      [clamped]
    );
    return rows.map(rowToNode);
  }

  // ===========================================================================
  // Edge lookups (canonical `(kind, other_endpoint, line_key, col_key)` order)
  // ===========================================================================

  async getOutgoingEdges(
    sourceId: string,
    kinds?: EdgeKind[],
    provenance?: string
  ): Promise<Edge[]> {
    const src = stripNullBytes(sourceId);
    const kindArr = kinds && kinds.length > 0 ? kinds : null;
    const prov = provenance ? stripNullBytes(provenance) : null;
    const rows = await this.q<PgEdgeRow>(
      `SELECT id AS source, target, kind, line, col, provenance, metadata
       FROM ${this.quotedSchema}.edges
       WHERE id = $1
         AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
         AND ($3::text IS NULL OR provenance = $3::text)
       ORDER BY kind ASC, target ASC, line_key ASC, col_key ASC`,
      [src, kindArr, prov]
    );
    return rows.map(rowToEdge);
  }

  async getIncomingEdges(targetId: string, kinds?: EdgeKind[]): Promise<Edge[]> {
    const tgt = stripNullBytes(targetId);
    const kindArr = kinds && kinds.length > 0 ? kinds : null;
    const rows = await this.q<PgEdgeRow>(
      `SELECT id AS source, target, kind, line, col, provenance, metadata
       FROM ${this.quotedSchema}.edges
       WHERE target = $1
         AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
       ORDER BY kind ASC, id ASC, line_key ASC, col_key ASC`,
      [tgt, kindArr]
    );
    return rows.map(rowToEdge);
  }

  async getEdgesForNodes(
    nodeIds: readonly string[],
    direction: 'outgoing' | 'incoming' | 'both',
    kinds?: EdgeKind[]
  ): Promise<Edge[]> {
    this.assertOpen();
    if (nodeIds.length === 0) return [];
    const ids = [...new Set(nodeIds.map(stripNullBytes))];
    const kindArr = kinds && kinds.length > 0 ? kinds : null;

    const out: Edge[] = [];
    if (direction === 'outgoing' || direction === 'both') {
      const rows = await this.q<PgEdgeRow>(
        `SELECT id AS source, target, kind, line, col, provenance, metadata
         FROM ${this.quotedSchema}.edges
         WHERE id = ANY($1::text[])
           AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
         ORDER BY id ASC, kind ASC, target ASC, line_key ASC, col_key ASC`,
        [ids, kindArr]
      );
      for (const row of rows) out.push(rowToEdge(row));
    }
    if (direction === 'incoming' || direction === 'both') {
      const rows = await this.q<PgEdgeRow>(
        `SELECT id AS source, target, kind, line, col, provenance, metadata
         FROM ${this.quotedSchema}.edges
         WHERE target = ANY($1::text[])
           AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
         ORDER BY target ASC, kind ASC, id ASC, line_key ASC, col_key ASC`,
        [ids, kindArr]
      );
      for (const row of rows) out.push(rowToEdge(row));
    }
    return out;
  }

  async getEdgesAndNeighbors(
    nodeIds: readonly string[],
    direction: 'outgoing' | 'incoming' | 'both',
    kinds?: EdgeKind[]
  ): Promise<{ edges: Edge[]; nodes: Map<string, Node> }> {
    this.assertOpen();
    const edges: Edge[] = [];
    const nodes = new Map<string, Node>();
    if (nodeIds.length === 0) return { edges, nodes };

    const ids = [...new Set(nodeIds.map(stripNullBytes))];
    const kindArr = kinds && kinds.length > 0 ? kinds : null;

    const stripJoinedNode = (row: Record<string, unknown>): PgNodeRow => ({
      id: row.n_id as string,
      kind: row.n_kind as string,
      name: row.n_name as string,
      qualified_name: row.n_qualified_name as string,
      file_path: row.n_file_path as string,
      language: row.n_language as string,
      start_line: row.n_start_line as number,
      end_line: row.n_end_line as number,
      start_column: row.n_start_column as number,
      end_column: row.n_end_column as number,
      docstring: row.n_docstring as string | null,
      signature: row.n_signature as string | null,
      visibility: row.n_visibility as string | null,
      is_exported: row.n_is_exported as boolean | null,
      is_async: row.n_is_async as boolean | null,
      is_static: row.n_is_static as boolean | null,
      is_abstract: row.n_is_abstract as boolean | null,
      decorators: row.n_decorators as string | null,
      type_parameters: row.n_type_parameters as string | null,
      return_type: row.n_return_type as string | null,
      file_seq: row.n_file_seq as number,
      updated_at: row.n_updated_at as number,
    });

    const runOutgoing = () =>
      this.q<Record<string, unknown>>(
        `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata,
                n.id AS n_id, n.kind AS n_kind, n.name AS n_name, n.qualified_name AS n_qualified_name,
                n.file_path AS n_file_path, n.language AS n_language,
                n.start_line AS n_start_line, n.end_line AS n_end_line,
                n.start_column AS n_start_column, n.end_column AS n_end_column,
                n.docstring AS n_docstring, n.signature AS n_signature, n.visibility AS n_visibility,
                n.is_exported AS n_is_exported, n.is_async AS n_is_async,
                n.is_static AS n_is_static, n.is_abstract AS n_is_abstract,
                n.decorators AS n_decorators, n.type_parameters AS n_type_parameters,
                n.return_type AS n_return_type, n.file_seq AS n_file_seq, n.updated_at AS n_updated_at
         FROM ${this.quotedSchema}.edges e
         LEFT JOIN ${this.quotedSchema}.nodes n ON n.id = e.target
         WHERE e.id = ANY($1::text[])
           AND ($2::text[] IS NULL OR e.kind = ANY($2::text[]))
         ORDER BY e.id ASC, e.kind ASC, e.target ASC, e.line_key ASC, e.col_key ASC`,
        [ids, kindArr]
      );

    const runIncoming = () =>
      this.q<Record<string, unknown>>(
        `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata,
                n.id AS n_id, n.kind AS n_kind, n.name AS n_name, n.qualified_name AS n_qualified_name,
                n.file_path AS n_file_path, n.language AS n_language,
                n.start_line AS n_start_line, n.end_line AS n_end_line,
                n.start_column AS n_start_column, n.end_column AS n_end_column,
                n.docstring AS n_docstring, n.signature AS n_signature, n.visibility AS n_visibility,
                n.is_exported AS n_is_exported, n.is_async AS n_is_async,
                n.is_static AS n_is_static, n.is_abstract AS n_is_abstract,
                n.decorators AS n_decorators, n.type_parameters AS n_type_parameters,
                n.return_type AS n_return_type, n.file_seq AS n_file_seq, n.updated_at AS n_updated_at
         FROM ${this.quotedSchema}.edges e
         LEFT JOIN ${this.quotedSchema}.nodes n ON n.id = e.id
         WHERE e.target = ANY($1::text[])
           AND ($2::text[] IS NULL OR e.kind = ANY($2::text[]))
         ORDER BY e.target ASC, e.kind ASC, e.id ASC, e.line_key ASC, e.col_key ASC`,
        [ids, kindArr]
      );

    const legs =
      direction === 'both'
        ? await Promise.all([runOutgoing(), runIncoming()])
        : [direction === 'outgoing' ? await runOutgoing() : await runIncoming()];

    for (const rows of legs) {
      for (const row of rows) {
        edges.push(rowToEdge(row as unknown as PgEdgeRow));
        if (row.n_id == null) continue;
        const n = rowToNode(stripJoinedNode(row));
        if (!nodes.has(n.id)) nodes.set(n.id, n);
      }
    }
    return { edges, nodes };
  }

  async findEdgesBetweenNodes(nodeIds: string[], kinds?: EdgeKind[]): Promise<Edge[]> {
    this.assertOpen();
    if (nodeIds.length === 0) return [];
    const ids = [...new Set(nodeIds.map(stripNullBytes))];
    const kindArr = kinds && kinds.length > 0 ? kinds : null;
    const rows = await this.q<PgEdgeRow>(
      `SELECT id AS source, target, kind, line, col, provenance, metadata
       FROM ${this.quotedSchema}.edges
       WHERE id = ANY($1::text[])
         AND target = ANY($1::text[])
         AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
       ORDER BY id ASC, kind ASC, target ASC, line_key ASC, col_key ASC`,
      [ids, kindArr]
    );
    return rows.map(rowToEdge);
  }

  // ===========================================================================
  // Full-text & substring search (SearchShim default + PG search_tsv/LIKE fallback)
  // ===========================================================================

  async searchNodes(query: string, options: SearchOptions = {}): Promise<SearchResult[]> {
    this.assertOpen();
    const shim = await this.shimQB();
    if (shim) return shim.qb.searchNodes(query, options);

    const { limit = 100, offset = 0 } = options;
    const cleanQuery = stripNullBytes(query);
    const parsed = parseQuery(cleanQuery);
    const kinds =
      parsed.kinds.length > 0
        ? Array.from(new Set([...(options.kinds ?? []), ...parsed.kinds]))
        : options.kinds;
    const languages =
      parsed.languages.length > 0
        ? Array.from(new Set([...(options.languages ?? []), ...parsed.languages]))
        : options.languages;
    const { pathFilters, nameFilters } = parsed;
    const text = parsed.text;

    let results = text
      ? await this.searchNodesFullText(text, { kinds, languages, limit, offset })
      : await this.searchAllByFilters({ kinds, languages, limit: limit * 5 });

    if (results.length === 0 && text.length >= 2) {
      results = await this.searchNodesLike(text, { kinds, languages, limit, offset });
    }

    if (results.length === 0 && text.length >= 3) {
      results = await this.searchNodesFuzzy(text, { kinds, languages, limit });
    }

    // Exact-name supplement: ensure short exact-name matches are always candidates.
    if (results.length > 0 && cleanQuery) {
      const existingIds = new Set(results.map((r) => r.node.id));
      const maxScore = Math.max(...results.map((r) => r.score));
      const terms = cleanQuery
        .split(/\s+/)
        .map((t) => t.trim().toLowerCase())
        .filter((t) => t.length >= 2);
      if (terms.length > 0) {
        const rows = await this.q<PgNodeRow>(
          `SELECT id, kind, name, qualified_name, file_path, language,
                  start_line, end_line, start_column, end_column,
                  docstring, signature, visibility,
                  is_exported, is_async, is_static, is_abstract,
                  decorators, type_parameters, return_type, file_seq, updated_at
           FROM ${this.quotedSchema}.nodes
           WHERE name_lower = ANY($1::text[])
             AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
             AND ($3::text[] IS NULL OR language = ANY($3::text[]))`,
          [
            [...new Set(terms)],
            kinds && kinds.length > 0 ? kinds : null,
            languages && languages.length > 0 ? languages : null,
          ]
        );
        const perTerm = new Map<string, PgNodeRow[]>();
        for (const t of terms) perTerm.set(t, []);
        for (const row of rows) perTerm.get(row.name.toLowerCase())?.push(row);
        for (const term of terms) {
          for (const row of (perTerm.get(term) ?? []).slice(0, 20)) {
            if (!existingIds.has(row.id)) {
              results.push({ node: rowToNode(row), score: maxScore });
              existingIds.add(row.id);
            }
          }
        }
      }
    }

    // Multi-signal rescoring (identical helpers to SQLite & SpannerStore).
    if (results.length > 0 && (text || cleanQuery)) {
      const scoringQuery = text || cleanQuery;
      results = results.map((r) => ({
        ...r,
        score:
          r.score +
          kindBonus(r.node.kind) +
          scorePathRelevance(r.node.filePath, scoringQuery, this.projectNameTokens) +
          nameMatchBonus(r.node.name, scoringQuery),
      }));
      results.sort((a, b) => b.score - a.score);
      if (results.length > limit) results = results.slice(0, limit);
    }

    if (pathFilters.length > 0) {
      const lowered = pathFilters.map((p) => p.toLowerCase());
      results = results.filter((r) => {
        const fp = r.node.filePath.toLowerCase();
        return lowered.some((p) => fp.includes(p));
      });
    }
    if (nameFilters.length > 0) {
      const lowered = nameFilters.map((n) => n.toLowerCase());
      results = results.filter((r) => {
        const nm = r.node.name.toLowerCase();
        return lowered.some((n) => nm.includes(n));
      });
    }

    return results;
  }

  private async searchNodesFullText(
    query: string,
    options: SearchOptions
  ): Promise<SearchResult[]> {
    const { kinds, languages, limit = 100, offset = 0 } = options;
    const clean = stripNullBytes(query);

    // Mirror SQLite FTS5 `searchNodesFTS` (`"${term}"*` joined by `OR` across
    // whitespace terms): split on whitespace (and `::`) first, then join intra-term
    // Unicode letter/number lexemes (e.g. snake_case `clamp_risk`) as an adjacent
    // phrase prefix `('clamp' <-> 'risk':*)` so underscore-joined terms do not
    // widen into an unanchored `'clamp':* | 'risk':*` union.
    const termExprs: string[] = [];
    for (const rawTerm of clean.replace(/::/g, ' ').split(/\s+/)) {
      if (!rawTerm) continue;
      const subTokens = rawTerm
        .split(/[^\p{L}\p{N}]+/u)
        .map((t) => t.trim().toLowerCase())
        .filter((t) => t.length > 0);
      if (subTokens.length === 0) continue;
      if (subTokens.length === 1 && /^(?:and|or|not|near)$/i.test(subTokens[0]!)) {
        continue;
      }
      if (subTokens.length === 1) {
        termExprs.push(`'${subTokens[0]!}':*`);
      } else {
        const phrase = subTokens
          .map((tok, idx) => (idx === subTokens.length - 1 ? `'${tok}':*` : `'${tok}'`))
          .join(' <-> ');
        termExprs.push(`(${phrase})`);
      }
    }

    if (termExprs.length === 0) return [];

    const tsQueryExpr = [...new Set(termExprs)].join(' | ');
    const ftsLimit = Math.max(Math.trunc(limit) * 5, 100);
    const kindArr = kinds && kinds.length > 0 ? kinds : null;
    const langArr = languages && languages.length > 0 ? languages : null;

    const rows = await this.q<PgNodeRow & { score: number }>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at,
              (ts_rank_cd('{0.05, 0.1, 0.25, 1.0}', search_tsv, to_tsquery('simple', $1)) * 20.0)::double precision AS score
       FROM ${this.quotedSchema}.nodes
       WHERE search_tsv @@ to_tsquery('simple', $1)
         AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
         AND ($3::text[] IS NULL OR language = ANY($3::text[]))
       ORDER BY score DESC, name ASC
       LIMIT $4::int OFFSET $5::int`,
      [tsQueryExpr, kindArr, langArr, ftsLimit, Math.max(0, Math.trunc(offset))]
    );

    return rows.map((row) => ({ node: rowToNode(row), score: Number(row.score) }));
  }

  private async searchAllByFilters(options: {
    kinds?: NodeKind[];
    languages?: Language[];
    limit: number;
  }): Promise<SearchResult[]> {
    const { kinds, languages, limit } = options;
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE ($1::text[] IS NULL OR kind = ANY($1::text[]))
         AND ($2::text[] IS NULL OR language = ANY($2::text[]))
       ORDER BY name ASC
       LIMIT $3::int`,
      [
        kinds && kinds.length > 0 ? kinds : null,
        languages && languages.length > 0 ? languages : null,
        Math.max(0, Math.trunc(limit)),
      ]
    );
    return rows.map((row) => ({ node: rowToNode(row), score: 1 }));
  }

  private async searchNodesLike(
    query: string,
    options: SearchOptions
  ): Promise<SearchResult[]> {
    const { kinds, languages, limit = 100, offset = 0 } = options;
    const lowered = stripNullBytes(query).toLowerCase();
    const escaped = escapePgLike(lowered);
    const startsWith = `${escaped}%`;
    const contains = `%${escaped}%`;

    const rows = await this.q<PgNodeRow & { score: number }>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at,
              (CASE
                WHEN name_lower = $1 THEN 1.0
                WHEN name_lower LIKE $2 ESCAPE '\\' THEN 0.9
                WHEN name_lower LIKE $3 ESCAPE '\\' THEN 0.8
                WHEN lower(qualified_name) LIKE $3 ESCAPE '\\' THEN 0.7
                ELSE 0.5
              END)::double precision AS score
       FROM ${this.quotedSchema}.nodes
       WHERE (name_lower LIKE $3 ESCAPE '\\' OR lower(qualified_name) LIKE $3 ESCAPE '\\')
         AND ($4::text[] IS NULL OR kind = ANY($4::text[]))
         AND ($5::text[] IS NULL OR language = ANY($5::text[]))
       ORDER BY score DESC, char_length(name) ASC, name ASC
       LIMIT $6::int OFFSET $7::int`,
      [
        lowered,
        startsWith,
        contains,
        kinds && kinds.length > 0 ? kinds : null,
        languages && languages.length > 0 ? languages : null,
        Math.max(0, Math.trunc(limit)),
        Math.max(0, Math.trunc(offset)),
      ]
    );
    return rows.map((row) => ({ node: rowToNode(row), score: Number(row.score) }));
  }

  private async searchNodesFuzzy(
    text: string,
    options: { kinds?: NodeKind[]; languages?: Language[]; limit: number }
  ): Promise<SearchResult[]> {
    const { kinds, languages, limit } = options;
    const lowered = stripNullBytes(text).toLowerCase();
    const maxDist = lowered.length <= 4 ? 1 : 2;

    if (this.namesCache === null) {
      if (!this.namesCacheInFlight) {
        const p = this.q<{ name: string }>(
          `SELECT DISTINCT name FROM ${this.quotedSchema}.nodes`
        )
          .then((rows) => {
            const names = rows.map((r) => r.name);
            this.namesCache = names;
            if (this.namesCacheInFlight === p) this.namesCacheInFlight = null;
            return names;
          })
          .catch((err) => {
            if (this.namesCacheInFlight === p) this.namesCacheInFlight = null;
            throw err;
          });
        this.namesCacheInFlight = p;
      }
      await this.namesCacheInFlight;
    }

    const allNames = this.namesCache ?? [];
    const candidates: Array<{ name: string; dist: number }> = [];
    for (const name of allNames) {
      const dist = boundedEditDistance(name.toLowerCase(), lowered, maxDist);
      if (dist <= maxDist) candidates.push({ name, dist });
    }
    candidates.sort((a, b) => a.dist - b.dist || comparePgCCollation(a.name, b.name));
    const capped = candidates.slice(0, Math.max(limit * 2, 50));
    if (capped.length === 0) return [];

    const distByName = new Map(capped.map((c) => [c.name, c.dist]));
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE name = ANY($1::text[])
         AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
         AND ($3::text[] IS NULL OR language = ANY($3::text[]))`,
      [
        capped.map((c) => c.name),
        kinds && kinds.length > 0 ? kinds : null,
        languages && languages.length > 0 ? languages : null,
      ]
    );

    const byName = new Map<string, PgNodeRow[]>();
    for (const c of capped) byName.set(c.name, []);
    for (const row of rows) byName.get(row.name)?.push(row);

    const results: SearchResult[] = [];
    const seen = new Set<string>();
    for (const c of capped) {
      if (results.length >= limit) break;
      const dist = distByName.get(c.name) ?? maxDist;
      for (const row of (byName.get(c.name) ?? []).slice(0, 5)) {
        if (seen.has(row.id)) continue;
        seen.add(row.id);
        results.push({ node: rowToNode(row), score: 1 / (1 + dist) });
        if (results.length >= limit) break;
      }
    }
    return results;
  }

  async searchNodesMulti(
    queries: string[],
    options: SearchOptions = {}
  ): Promise<Map<string, SearchResult[]>> {
    this.assertOpen();
    const shim = await this.shimQB();
    if (shim) return new Map(queries.map((qy) => [qy, shim.qb.searchNodes(qy, options)]));

    const out = new Map<string, SearchResult[]>();
    for (const qy of queries) out.set(qy, []);
    const unique = [...new Set(queries)];
    if (unique.length === 0) return out;

    const lists = await Promise.all(
      unique.map((qy) => this.searchNodes(qy, options).catch(() => [] as SearchResult[]))
    );
    unique.forEach((qy, i) => out.set(qy, lists[i]!));
    return out;
  }

  async findNodesByExactName(
    names: string[],
    options: SearchOptions = {}
  ): Promise<SearchResult[]> {
    this.assertOpen();
    const shim = await this.shimQB();
    if (shim) return shim.qb.findNodesByExactName(names, options);
    if (names.length === 0) return [];

    const { kinds, languages, limit = 50 } = options;
    const lowered = names.map((n) => clampIndexedString(n.toLowerCase(), 2000));
    const uniqueLowered = [...new Set(lowered)];
    const kindArr = kinds && kinds.length > 0 ? kinds : null;
    const langArr = languages && languages.length > 0 ? languages : null;

    const fileRows = await this.q<{ name_lower: string; file_path: string }>(
      `SELECT DISTINCT name_lower, file_path
       FROM ${this.quotedSchema}.nodes
       WHERE name_lower = ANY($1::text[])
         AND ($2::text[] IS NULL OR kind = ANY($2::text[]))`,
      [uniqueLowered, kindArr]
    );
    const nameToFiles = new Map<string, Set<string>>();
    for (const n of lowered) nameToFiles.set(n, new Set());
    for (const r of fileRows) nameToFiles.get(r.name_lower)?.add(r.file_path);

    const distinctiveFiles = new Set<string>();
    for (const [, files] of nameToFiles) {
      if (files.size > 0 && files.size < 10) {
        for (const f of files) distinctiveFiles.add(f);
      }
    }

    const nodeRows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE name_lower = ANY($1::text[])
         AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
         AND ($3::text[] IS NULL OR language = ANY($3::text[]))`,
      [uniqueLowered, kindArr, langArr]
    );
    const byName = new Map<string, Node[]>();
    for (const n of lowered) byName.set(n, []);
    for (const row of nodeRows) {
      byName.get(row.name.toLowerCase())?.push(rowToNode(row));
    }

    const perNameLimit = Math.max(8, Math.ceil(limit / names.length));
    const allResults: SearchResult[] = [];
    const seenIds = new Set<string>();
    for (const name of names) {
      const key = clampIndexedString(name.toLowerCase(), 2000);
      const nameResults: SearchResult[] = [];
      for (const node of (byName.get(key) ?? []).slice(0, Math.max(perNameLimit * 3, 50))) {
        if (seenIds.has(node.id)) continue;
        nameResults.push({
          node,
          score: 1.0 + (distinctiveFiles.has(node.filePath) ? 20 : 0),
        });
      }
      nameResults.sort((a, b) => b.score - a.score);
      for (const r of nameResults.slice(0, perNameLimit)) {
        seenIds.add(r.node.id);
        allResults.push(r);
      }
    }
    allResults.sort((a, b) => b.score - a.score);
    return allResults.slice(0, limit);
  }

  async findNodesByNameSubstringMulti(
    substrings: string[],
    options: SearchOptions & { excludePrefix?: boolean } = {}
  ): Promise<Map<string, SearchResult[]>> {
    this.assertOpen();
    const shim = await this.shimQB();
    if (shim) {
      return new Map(
        substrings.map((sub) => [sub, shim.qb.findNodesByNameSubstring(sub, options)])
      );
    }

    const out = new Map<string, SearchResult[]>();
    for (const sub of substrings) out.set(sub, []);
    const unique = [...new Set(substrings.filter((s) => stripNullBytes(s).length > 0))];
    if (unique.length === 0) return out;

    const { kinds, languages, limit = 30, excludePrefix = false } = options;
    const terms: string[] = [];
    const pats: string[] = [];
    const prefixPats: string[] = [];
    for (const sub of unique) {
      const escaped = escapePgLike(sub.toLowerCase());
      terms.push(sub);
      pats.push(`%${escaped}%`);
      prefixPats.push(`${escaped}%`);
    }

    const rows = await this.q<PgNodeRow & { term: string }>(
      `SELECT q.term AS term,
              n.id, n.kind, n.name, n.qualified_name, n.file_path, n.language,
              n.start_line, n.end_line, n.start_column, n.end_column,
              n.docstring, n.signature, n.visibility,
              n.is_exported, n.is_async, n.is_static, n.is_abstract,
              n.decorators, n.type_parameters, n.return_type, n.file_seq, n.updated_at
       FROM unnest($1::text[], $2::text[], $3::text[]) AS q(term, pat, prefix_pat)
       CROSS JOIN LATERAL (
         SELECT id, kind, name, qualified_name, file_path, language,
                start_line, end_line, start_column, end_column,
                docstring, signature, visibility,
                is_exported, is_async, is_static, is_abstract,
                decorators, type_parameters, return_type, file_seq, updated_at
         FROM ${this.quotedSchema}.nodes
         WHERE name_lower LIKE q.pat ESCAPE '\\'
           AND (NOT $4::boolean OR name_lower NOT LIKE q.prefix_pat ESCAPE '\\')
           AND ($5::text[] IS NULL OR kind = ANY($5::text[]))
           AND ($6::text[] IS NULL OR language = ANY($6::text[]))
         ORDER BY char_length(name) ASC, name ASC
         LIMIT $7::int
       ) n`,
      [
        terms,
        pats,
        prefixPats,
        Boolean(excludePrefix),
        kinds && kinds.length > 0 ? kinds : null,
        languages && languages.length > 0 ? languages : null,
        Math.max(0, Math.trunc(limit)),
      ]
    );

    for (const row of rows) {
      out.get(row.term)?.push({ node: rowToNode(row), score: 1.0 });
    }
    return out;
  }

  async findNodesByNameSubstring(
    substring: string,
    options: SearchOptions & { excludePrefix?: boolean } = {}
  ): Promise<SearchResult[]> {
    this.assertOpen();
    const shim = await this.shimQB();
    if (shim) return shim.qb.findNodesByNameSubstring(substring, options);

    const { kinds, languages, limit = 30, excludePrefix = false } = options;
    const escaped = escapePgLike(substring.toLowerCase());
    const pat = `%${escaped}%`;
    const prefixPat = `${escaped}%`;

    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE name_lower LIKE $1 ESCAPE '\\'
         AND (NOT $2::boolean OR name_lower NOT LIKE $3 ESCAPE '\\')
         AND ($4::text[] IS NULL OR kind = ANY($4::text[]))
         AND ($5::text[] IS NULL OR language = ANY($5::text[]))
       ORDER BY char_length(name) ASC, name ASC
       LIMIT $6::int`,
      [
        pat,
        Boolean(excludePrefix),
        prefixPat,
        kinds && kinds.length > 0 ? kinds : null,
        languages && languages.length > 0 ? languages : null,
        Math.max(0, Math.trunc(limit)),
      ]
    );
    return rows.map((row) => ({ node: rowToNode(row), score: 1.0 }));
  }

  // ===========================================================================
  // Files, stored source contents & hydration reads
  // ===========================================================================

  async getFileByPath(filePath: string): Promise<FileRecord | null> {
    const rows = await this.q<PgFileRow>(
      `SELECT path, content_hash, scip_doc_hash, extractor_version, language,
              size, modified_at, indexed_at, node_count, errors
       FROM ${this.quotedSchema}.files
       WHERE path = $1`,
      [clampIndexedString(filePath, 2000)]
    );
    return rows[0] ? rowToFileRecord(rows[0]) : null;
  }

  async getFilesByPaths(paths: readonly string[]): Promise<Map<string, FileRecord>> {
    this.assertOpen();
    const out = new Map<string, FileRecord>();
    if (paths.length === 0) return out;
    const uniquePaths = [...new Set(paths.map((p) => clampIndexedString(p, 2000)))];
    const rows = await this.q<PgFileRow>(
      `SELECT path, content_hash, scip_doc_hash, extractor_version, language,
              size, modified_at, indexed_at, node_count, errors
       FROM ${this.quotedSchema}.files
       WHERE path = ANY($1::text[])`,
      [uniquePaths]
    );
    for (const r of rows) {
      const rec = rowToFileRecord(r);
      out.set(rec.path, rec);
    }
    return out;
  }

  async getFileContents(paths: readonly string[]): Promise<Map<string, string>> {
    this.assertOpen();
    const out = new Map<string, string>();
    if (paths.length === 0) return out;
    const uniquePaths = [...new Set(paths.map((p) => clampIndexedString(p, 2000)))];
    let rows: Array<{ path: string; content: string | null }>;
    try {
      rows = await this.q<{ path: string; content: string | null }>(
        `SELECT fc.path AS path, fc.content AS content
         FROM ${this.quotedSchema}.file_contents fc
         JOIN ${this.quotedSchema}.files f ON f.path = fc.path
         WHERE fc.path = ANY($1::text[])
           AND fc.content_hash = f.content_hash`,
        [uniquePaths]
      );
    } catch (err) {
      // Degrade ONLY on PostgreSQL `42P01` (`undefined_table` on pre-E3 schemas),
      // never masking `42501` permission or transport errors.
      if (isPgUndefinedTableError(err)) return out;
      throw asPostgresBackendError(err);
    }
    for (const r of rows) {
      if (typeof r.content === 'string') out.set(r.path, r.content);
    }
    return out;
  }

  async putFileContents(
    entries: Array<{ path: string; content: string; contentHash: string }>
  ): Promise<void> {
    this.assertOpen();
    if (entries.length === 0) return;

    // Deduplicate intra-batch by PK `path` (last write wins) and sort by `COLLATE "C"`
    // byte order so concurrent processes acquire row locks deterministically.
    const byPath = new Map<string, { path: string; content: string; content_hash: string }>();
    for (const e of entries) {
      const p = clampIndexedString(e.path, 2000);
      byPath.set(p, {
        path: p,
        content: stripNullBytes(e.content),
        content_hash: stripNullBytes(e.contentHash),
      });
    }
    const deduped = [...byPath.values()].sort((a, b) => comparePgCCollation(a.path, b.path));
    const maxBytes = resolvePgUnnestByteBudget();
    const chunks = chunkRowsByByteBudget(
      deduped,
      WRITE_ROW_CHUNK,
      maxBytes,
      (r) =>
        64 +
        Buffer.byteLength(r.path, 'utf8') +
        Buffer.byteLength(r.content, 'utf8') +
        Buffer.byteLength(r.content_hash, 'utf8')
    );

    try {
      for (const slice of chunks) {
        await withPgTransientRetry(() =>
          withPgTransaction(this.pool, async (tx) => {
            await tx.query(
              `INSERT INTO ${this.quotedSchema}.file_contents (path, content, content_hash)
               SELECT * FROM unnest($1::text[], $2::text[], $3::text[])
               ON CONFLICT (path) DO UPDATE SET
                 content = EXCLUDED.content,
                 content_hash = EXCLUDED.content_hash`,
              [
                slice.map((r) => r.path),
                slice.map((r) => r.content),
                slice.map((r) => r.content_hash),
              ]
            );
          })
        );
      }
    } catch (err) {
      const wrapped = asPostgresBackendError(err);
      if (isPgUndefinedTableError(err) || isPgUndefinedTableError(wrapped)) return;
      throw wrapped;
    }
  }

  async scipCoverageExists(): Promise<boolean> {
    const rows = await this.q<{ one: number }>(
      `SELECT 1 AS one
       FROM ${this.quotedSchema}.files
       WHERE scip_doc_hash IS NOT NULL AND scip_doc_hash <> ''
       LIMIT 1`
    );
    return rows.length > 0;
  }

  async hasAnyGraphRows(): Promise<boolean> {
    const nodeRows = await this.q<{ one: number }>(
      `SELECT 1 AS one FROM ${this.quotedSchema}.nodes LIMIT 1`
    );
    if (nodeRows.length > 0) return true;
    const refRows = await this.q<{ one: number }>(
      `SELECT 1 AS one FROM ${this.quotedSchema}.unresolved_refs LIMIT 1`
    );
    return refRows.length > 0;
  }

  async filterPathsWithRemoteNodes(filePaths: string[]): Promise<string[]> {
    this.assertOpen();
    if (filePaths.length === 0) return [];
    const CHUNK = 2_000;
    const found: string[] = [];
    for (let i = 0; i < filePaths.length; i += CHUNK) {
      const slice = filePaths.slice(i, i + CHUNK).map((p) => clampIndexedString(p, 2000));
      const rows = await this.q<{ file_path: string }>(
        `SELECT DISTINCT file_path
         FROM ${this.quotedSchema}.nodes
         WHERE file_path = ANY($1::text[])`,
        [slice]
      );
      for (const r of rows) found.push(r.file_path);
    }
    return found;
  }

  async getAllFiles(): Promise<FileRecord[]> {
    const rows = await this.q<PgFileRow>(
      `SELECT path, content_hash, scip_doc_hash, extractor_version, language,
              size, modified_at, indexed_at, node_count, errors
       FROM ${this.quotedSchema}.files
       ORDER BY path ASC`
    );
    return rows.map(rowToFileRecord);
  }

  async getIncomingEdgesForFiles(
    paths: string[]
  ): Promise<Array<Edge & { targetName: string; targetKind: string; sourceFilePath: string }>> {
    this.assertOpen();
    if (paths.length === 0) return [];
    const clamped = [...new Set(paths.map((p) => clampIndexedString(p, 2000)))];
    const rows = await this.q<
      PgEdgeRow & { target_name: string; target_kind: string; source_file_path: string }
    >(
      `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata,
              tgt.name AS target_name, tgt.kind AS target_kind, e.source_file_path
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes tgt ON tgt.id = e.target
       WHERE tgt.file_path = ANY($1::text[])
         AND e.kind <> 'contains'
       ORDER BY e.id ASC, e.target ASC, e.kind ASC, e.line_key ASC, e.col_key ASC`,
      [clamped]
    );
    return rows.map((r) => ({
      ...rowToEdge(r),
      targetName: r.target_name,
      targetKind: r.target_kind,
      sourceFilePath: r.source_file_path,
    }));
  }

  async getNodesByFilePaths(paths: string[]): Promise<Node[]> {
    this.assertOpen();
    if (paths.length === 0) return [];
    const clamped = [...new Set(paths.map((p) => clampIndexedString(p, 2000)))];
    const rows = await this.q<PgNodeRow>(
      `SELECT id, kind, name, qualified_name, file_path, language,
              start_line, end_line, start_column, end_column,
              docstring, signature, visibility,
              is_exported, is_async, is_static, is_abstract,
              decorators, type_parameters, return_type, file_seq, updated_at
       FROM ${this.quotedSchema}.nodes
       WHERE file_path = ANY($1::text[])
       ORDER BY id ASC`,
      [clamped]
    );
    return rows.map(rowToNode);
  }

  async getEdgesBySourceFiles(paths: string[]): Promise<Edge[]> {
    this.assertOpen();
    if (paths.length === 0) return [];
    const clamped = [...new Set(paths.map((p) => clampIndexedString(p, 2000)))];
    const rows = await this.q<PgEdgeRow>(
      `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes s ON s.id = e.id
       WHERE s.file_path = ANY($1::text[])
       ORDER BY e.id ASC, e.target ASC, e.kind ASC, e.line_key ASC, e.col_key ASC`,
      [clamped]
    );
    return rows.map(rowToEdge);
  }

  async getImplementsEdgesByTargetNames(baseNames: string[]): Promise<Edge[]> {
    this.assertOpen();
    if (baseNames.length === 0) return [];
    const clamped = [...new Set(baseNames.map((n) => clampIndexedString(n, 2000)))];
    const rows = await this.q<PgEdgeRow>(
      `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes t ON t.id = e.target
       WHERE e.kind IN ('implements', 'extends')
         AND t.name = ANY($1::text[])
       ORDER BY e.id ASC, e.target ASC, e.kind ASC, e.line_key ASC, e.col_key ASC`,
      [clamped]
    );
    return rows.map(rowToEdge);
  }

  async getMethodsOfClasses(classIds: string[]): Promise<{ edges: Edge[]; methods: Node[] }> {
    this.assertOpen();
    if (classIds.length === 0) return { edges: [], methods: [] };
    const uniqueIds = [...new Set(classIds.map(stripNullBytes))];
    const rows = await this.q<PgNodeRow & { source: string; target: string }>(
      `SELECT e.id AS source, e.target,
              n.id, n.kind, n.name, n.qualified_name, n.file_path, n.language,
              n.start_line, n.end_line, n.start_column, n.end_column,
              n.docstring, n.signature, n.visibility,
              n.is_exported, n.is_async, n.is_static, n.is_abstract,
              n.decorators, n.type_parameters, n.return_type, n.file_seq, n.updated_at
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes n ON n.id = e.target
       WHERE e.kind = 'contains'
         AND e.id = ANY($1::text[])
         AND n.kind = 'method'
       ORDER BY e.id ASC, e.target ASC`,
      [uniqueIds]
    );
    const edges: Edge[] = [];
    const methods: Node[] = [];
    const seen = new Set<string>();
    for (const r of rows) {
      edges.push({ source: r.source, target: r.target, kind: 'contains' });
      if (!seen.has(r.id)) {
        seen.add(r.id);
        methods.push(rowToNode(r));
      }
    }
    return { edges, methods };
  }

  async getFailedRefsByTails(tails: string[]): Promise<Array<Record<string, unknown>>> {
    this.assertOpen();
    if (tails.length === 0) return [];
    const uniqueTails = [...new Set(tails.map((t) => clampIndexedString(t, 2000)))];
    return this.q<Record<string, unknown>>(
      `SELECT seq, from_node_id, reference_name, reference_kind, line, col, candidates,
              file_path, language, status, name_tail
       FROM ${this.quotedSchema}.unresolved_refs
       WHERE status = 'failed'
         AND name_tail = ANY($1::text[])
       ORDER BY seq ASC, ref_id ASC`,
      [uniqueTails]
    );
  }

  async getVerifiedOverridesBySourceIds(ids: string[]): Promise<Edge[]> {
    this.assertOpen();
    if (ids.length === 0) return [];
    const uniqueIds = [...new Set(ids.map(stripNullBytes))];
    const rows = await this.q<PgEdgeRow>(
      `SELECT id AS source, target, kind, line, col, provenance, metadata
       FROM ${this.quotedSchema}.edges
       WHERE id = ANY($1::text[])
         AND kind = 'overrides'
         AND provenance = 'scip'
       ORDER BY target ASC, id ASC, line_key ASC, col_key ASC`,
      [uniqueIds]
    );
    return rows.map(rowToEdge);
  }

  async dumpGraphForVerification(): Promise<{ nodes: string[]; edges: string[] }> {
    const nodeRows = await this.q<{
      kind: string;
      name: string;
      file_path: string;
      start_line: number;
      end_line: number;
    }>(
      `SELECT kind, name, file_path, start_line, end_line
       FROM ${this.quotedSchema}.nodes
       ORDER BY file_path ASC, start_line ASC, kind ASC, name ASC`
    );
    const edgeRows = await this.q<{
      src: string;
      tgt: string;
      kind: string;
      line: number | null;
      prov: string;
    }>(
      `SELECT (s.file_path || ':' || s.name) COLLATE "C" AS src,
              (t.file_path || ':' || t.name) COLLATE "C" AS tgt,
              e.kind AS kind,
              e.line AS line,
              COALESCE(e.provenance, '') COLLATE "C" AS prov
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes s ON s.id = e.id
       JOIN ${this.quotedSchema}.nodes t ON t.id = e.target
       ORDER BY src ASC, tgt ASC, kind ASC, line ASC NULLS FIRST, prov ASC`
    );
    return {
      nodes: nodeRows.map((r) => JSON.stringify(r)),
      edges: edgeRows.map((r) => JSON.stringify(r)),
    };
  }

  async getAllFilePaths(): Promise<string[]> {
    const rows = await this.q<{ path: string }>(
      `SELECT path FROM ${this.quotedSchema}.files ORDER BY path ASC`
    );
    return rows.map((r) => r.path);
  }

  async getDependentFilePaths(filePath: string): Promise<string[]> {
    const clamped = clampIndexedString(filePath, 2000);
    const rows = await this.q<{ fp: string }>(
      `SELECT DISTINCT src.file_path AS fp
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes tgt ON tgt.id = e.target
       JOIN ${this.quotedSchema}.nodes src ON src.id = e.id
       WHERE tgt.file_path = $1
         AND e.kind <> 'contains'
         AND src.file_path <> $1`,
      [clamped]
    );
    return rows.map((r) => r.fp);
  }

  async getDependencyFilePaths(filePath: string): Promise<string[]> {
    const clamped = clampIndexedString(filePath, 2000);
    const rows = await this.q<{ fp: string }>(
      `SELECT DISTINCT tgt.file_path AS fp
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes src ON src.id = e.id
       JOIN ${this.quotedSchema}.nodes tgt ON tgt.id = e.target
       WHERE src.file_path = $1
         AND e.kind <> 'contains'
         AND tgt.file_path <> $1`,
      [clamped]
    );
    return rows.map((r) => r.fp);
  }

  async getNodeNamesByFiles(filePaths: string[]): Promise<string[]> {
    this.assertOpen();
    if (filePaths.length === 0) return [];
    const clamped = [...new Set(filePaths.map((p) => clampIndexedString(p, 2000)))];
    const rows = await this.q<{ name: string }>(
      `SELECT DISTINCT name
       FROM ${this.quotedSchema}.nodes
       WHERE file_path = ANY($1::text[])`,
      [clamped]
    );
    return rows.map((r) => r.name);
  }

  async getFilesContainingLowerNames(lowerNames: string[]): Promise<Map<string, Set<string>>> {
    this.assertOpen();
    const out = new Map<string, Set<string>>();
    if (lowerNames.length === 0) return out;
    const unique = [...new Set(lowerNames.map((n) => clampIndexedString(n.toLowerCase(), 2000)))];
    const rows = await this.q<{ file_path: string; name_lower: string }>(
      `SELECT DISTINCT file_path, name_lower
       FROM ${this.quotedSchema}.nodes
       WHERE name_lower = ANY($1::text[])`,
      [unique]
    );
    for (const r of rows) {
      let set = out.get(r.file_path);
      if (!set) {
        set = new Set();
        out.set(r.file_path, set);
      }
      set.add(r.name_lower);
    }
    return out;
  }

  async getNodeNamesGroupedByFile(filePaths: string[]): Promise<Map<string, Set<string>>> {
    this.assertOpen();
    const out = new Map<string, Set<string>>();
    for (const p of filePaths) out.set(p, new Set());
    if (filePaths.length === 0) return out;
    const unique = [...new Set(filePaths.map((p) => clampIndexedString(p, 2000)))];
    const rows = await this.q<{ file_path: string; name: string }>(
      `SELECT DISTINCT file_path, name
       FROM ${this.quotedSchema}.nodes
       WHERE file_path = ANY($1::text[])`,
      [unique]
    );
    for (const r of rows) {
      out.get(r.file_path)?.add(r.name);
    }
    return out;
  }

  // ===========================================================================
  // Stats, status & analytics
  // ===========================================================================

  async getStats(): Promise<GraphStats> {
    this.assertOpen();
    if (this.statsCache) return this.statsCache;
    const p = this.readAggregate<GraphStats>('agg_graph_stats').then((hit) =>
      hit !== undefined ? hit : this.computeStats()
    );
    this.statsCache = p;
    p.catch(() => {
      if (this.statsCache === p) this.statsCache = null;
    });
    return p;
  }

  private async readAggregate<T>(key: string): Promise<T | undefined> {
    const raw = await this.getMetadata(key);
    if (raw === null) return undefined;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return undefined;
    }
  }

  private async computeStats(): Promise<GraphStats> {
    const [counts, nodeKindRows, edgeKindRows, langRows] = await Promise.all([
      this.q<{ node_count: number; edge_count: number; file_count: number }>(
        `SELECT
           (SELECT COUNT(*) FROM ${this.quotedSchema}.nodes) AS node_count,
           (SELECT COUNT(*) FROM ${this.quotedSchema}.edges) AS edge_count,
           (SELECT COUNT(*) FROM ${this.quotedSchema}.files) AS file_count`
      ).then((r) => r[0]),
      this.q<{ kind: string; count: number }>(
        `SELECT kind, COUNT(*) AS count FROM ${this.quotedSchema}.nodes GROUP BY kind`
      ),
      this.q<{ kind: string; count: number }>(
        `SELECT kind, COUNT(*) AS count FROM ${this.quotedSchema}.edges GROUP BY kind`
      ),
      this.q<{ language: string; count: number }>(
        `SELECT language, COUNT(*) AS count FROM ${this.quotedSchema}.files GROUP BY language`
      ),
    ]);
    const nodesByKind = {} as Record<NodeKind, number>;
    for (const row of nodeKindRows) nodesByKind[row.kind as NodeKind] = Number(row.count);
    const edgesByKind = {} as Record<EdgeKind, number>;
    for (const row of edgeKindRows) edgesByKind[row.kind as EdgeKind] = Number(row.count);
    const filesByLanguage = {} as Record<Language, number>;
    for (const row of langRows) filesByLanguage[row.language as Language] = Number(row.count);
    return {
      nodeCount: Number(counts?.node_count ?? 0),
      edgeCount: Number(counts?.edge_count ?? 0),
      fileCount: Number(counts?.file_count ?? 0),
      nodesByKind,
      edgesByKind,
      filesByLanguage,
      dbSizeBytes: 0,
      walSizeBytes: 0,
      lastUpdated: Date.now(),
    };
  }

  async getNodeAndEdgeCount(): Promise<{ nodes: number; edges: number }> {
    const [row] = await this.q<{ nodes: number; edges: number }>(
      `SELECT
         (SELECT COUNT(*) FROM ${this.quotedSchema}.nodes) AS nodes,
         (SELECT COUNT(*) FROM ${this.quotedSchema}.edges) AS edges`
    );
    return { nodes: Number(row?.nodes ?? 0), edges: Number(row?.edges ?? 0) };
  }

  async getUnresolvedReferencesCount(): Promise<number> {
    const [row] = await this.q<{ n: number }>(
      `SELECT COUNT(*) AS n FROM ${this.quotedSchema}.unresolved_refs`
    );
    return Number(row?.n ?? 0);
  }

  async getTopUnresolvedRefNames(
    limit = 10
  ): Promise<Array<{ name: string; count: number }>> {
    const rows = await this.q<{ name: string; n: number }>(
      `SELECT reference_name AS name, COUNT(*) AS n
       FROM ${this.quotedSchema}.unresolved_refs
       GROUP BY reference_name
       ORDER BY n DESC, name ASC
       LIMIT $1::int`,
      [Math.max(0, Math.trunc(limit))]
    );
    return rows.map((r) => ({ name: r.name, count: Number(r.n) }));
  }

  async getUnresolvedDistinctCount(): Promise<number> {
    const [row] = await this.q<{ n: number }>(
      `SELECT COUNT(DISTINCT reference_name) AS n FROM ${this.quotedSchema}.unresolved_refs`
    );
    return Number(row?.n ?? 0);
  }

  async getEdgeProvenanceCounts(
    kinds?: EdgeKind[]
  ): Promise<Array<{ provenance: string; count: number }>> {
    const kindArr = kinds && kinds.length > 0 ? kinds : null;
    const rows = await this.q<{ provenance: string; count: number }>(
      `SELECT COALESCE(provenance, 'tree-sitter') AS provenance, COUNT(*) AS count
       FROM ${this.quotedSchema}.edges
       WHERE ($1::text[] IS NULL OR kind = ANY($1::text[]))
       GROUP BY COALESCE(provenance, 'tree-sitter')
       ORDER BY count DESC, provenance ASC`,
      [kindArr]
    );
    return rows.map((r) => ({ provenance: r.provenance, count: Number(r.count) }));
  }

  async getTopCallTargets(limit = 20): Promise<Array<{ id: string; count: number }>> {
    const rows = await this.q<{ id: string; count: number }>(
      `SELECT target AS id, COUNT(*) AS count
       FROM ${this.quotedSchema}.edges
       WHERE kind = 'calls'
       GROUP BY target
       ORDER BY count DESC, target ASC
       LIMIT $1::int`,
      [Math.max(0, Math.trunc(limit))]
    );
    return rows.map((r) => ({ id: r.id, count: Number(r.count) }));
  }

  async getLastIndexedAt(): Promise<number | null> {
    const [row] = await this.q<{ t: number | null }>(
      `SELECT MAX(indexed_at) AS t FROM ${this.quotedSchema}.files`
    );
    return row?.t == null ? null : Number(row.t);
  }

  async getDominantFile(): Promise<{
    filePath: string;
    edgeCount: number;
    nextEdgeCount: number;
  } | null> {
    this.assertOpen();
    if (this.dominantCache) return this.dominantCache;
    const p = this.readAggregate<{
      filePath: string;
      edgeCount: number;
      nextEdgeCount: number;
    } | null>('agg_dominant_file').then((hit) =>
      hit !== undefined ? hit : this.computeDominantFile()
    );
    this.dominantCache = p;
    p.catch(() => {
      if (this.dominantCache === p) this.dominantCache = null;
    });
    return p;
  }

  private async computeDominantFile(): Promise<{
    filePath: string;
    edgeCount: number;
    nextEdgeCount: number;
  } | null> {
    const rows = await this.q<{ file_path: string; edge_count: number }>(
      `SELECT n.file_path AS file_path, COUNT(*) AS edge_count
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes n ON e.id = n.id
       JOIN ${this.quotedSchema}.nodes m ON e.target = m.id
       WHERE n.file_path = m.file_path
       GROUP BY n.file_path
       ORDER BY edge_count DESC, file_path ASC
       LIMIT 20`
    );
    const filtered = rows.filter((r) => !isLowValueFile(r.file_path));
    if (filtered.length === 0 || Number(filtered[0]!.edge_count) < 20) return null;
    return {
      filePath: filtered[0]!.file_path,
      edgeCount: Number(filtered[0]!.edge_count),
      nextEdgeCount: Number(filtered[1]?.edge_count ?? 0),
    };
  }

  async getTopRouteFile(): Promise<{
    filePath: string;
    routeCount: number;
    totalRoutes: number;
  } | null> {
    const rows = await this.q<{ file_path: string; cnt: number }>(
      `SELECT file_path, COUNT(*) AS cnt
       FROM ${this.quotedSchema}.nodes
       WHERE kind = 'route'
       GROUP BY file_path
       ORDER BY cnt DESC, file_path ASC
       LIMIT 20`
    );
    const filtered = rows.filter((r) => !isLowValueFile(r.file_path));
    if (filtered.length === 0) return null;
    const totalRoutes = filtered.reduce((sum, r) => sum + Number(r.cnt), 0);
    const top = filtered[0]!;
    const topCnt = Number(top.cnt);
    if (totalRoutes < 3 || topCnt < 3) return null;
    if (topCnt / totalRoutes < 0.3) return null;
    return { filePath: top.file_path, routeCount: topCnt, totalRoutes };
  }

  async getRoutingManifest(limit = 40): Promise<{
    entries: Array<{
      url: string;
      handler: string;
      handlerFile: string;
      handlerLine: number;
      handlerKind: string;
    }>;
    topHandlerFile: string | null;
    topHandlerFileCount: number;
    totalRoutes: number;
  } | null> {
    const rows = await this.q<{
      url: string;
      handler: string;
      handler_file: string;
      handler_line: number;
      handler_kind: string;
    }>(
      `SELECT
         r.name AS url,
         h.name AS handler,
         h.file_path AS handler_file,
         h.start_line AS handler_line,
         h.kind AS handler_kind
       FROM ${this.quotedSchema}.nodes r
       JOIN ${this.quotedSchema}.edges e ON e.id = r.id
       JOIN ${this.quotedSchema}.nodes h ON e.target = h.id
       WHERE r.kind = 'route'
         AND e.kind IN ('references', 'calls')
         AND h.kind IN ('function', 'method', 'class')
       ORDER BY r.file_path ASC, r.start_line ASC
       LIMIT $1::int`,
      [Math.max(0, Math.trunc(limit))]
    );
    const filtered = rows.filter((r) => !isLowValueFile(r.handler_file));
    if (filtered.length < 3) return null;
    const fileCounts = new Map<string, number>();
    for (const r of filtered) {
      fileCounts.set(r.handler_file, (fileCounts.get(r.handler_file) ?? 0) + 1);
    }
    let topHandlerFile: string | null = null;
    let topHandlerFileCount = 0;
    for (const [file, count] of fileCounts) {
      if (count > topHandlerFileCount) {
        topHandlerFile = file;
        topHandlerFileCount = count;
      }
    }
    return {
      entries: filtered.map((r) => ({
        url: r.url,
        handler: r.handler,
        handlerFile: r.handler_file,
        handlerLine: Number(r.handler_line),
        handlerKind: r.handler_kind,
      })),
      topHandlerFile,
      topHandlerFileCount,
      totalRoutes: filtered.length,
    };
  }

  // ===========================================================================
  // Metadata, CAS / epoch fencing & name-segment vocabulary
  // ===========================================================================

  async getMetadata(key: string): Promise<string | null> {
    const rows = await this.q<{ value: string }>(
      `SELECT value FROM ${this.quotedSchema}.project_metadata WHERE key = $1`,
      [stripNullBytes(key)]
    );
    return rows[0]?.value ?? null;
  }

  async setMetadata(key: string, value: string): Promise<void> {
    this.assertOpen();
    const cleanKey = stripNullBytes(key);
    const cleanVal = stripNullBytes(value);
    try {
      await this.pool.query(
        `INSERT INTO ${this.quotedSchema}.project_metadata (key, value, updated_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (key) DO UPDATE SET
           value = EXCLUDED.value,
           updated_at = EXCLUDED.updated_at`,
        [cleanKey, cleanVal, Date.now()]
      );
      this.invalidateMetadataCacheKey(cleanKey);
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async casMetadata(
    key: string,
    next: string,
    allow: (current: string | null) => boolean
  ): Promise<boolean> {
    this.assertOpen();
    const cleanKey = stripNullBytes(key);
    const cleanNext = stripNullBytes(next);
    let callbackFailed = false;
    let callbackErr: unknown;

    try {
      const updated = await withPgTransaction(this.pool, async (tx) => {
        // Transaction-scoped advisory lock serializes initial missing-row CAS
        // races (where `SELECT ... FOR UPDATE` alone finds 0 tuples to lock).
        await tx.query('SELECT pg_advisory_xact_lock($1::int, hashtext($2::text))', [
          PG_META_CAS_LOCK_NAMESPACE,
          `${this.schemaName}:${cleanKey}`,
        ]);
        const res = await tx.query<{ value: string }>(
          `SELECT value FROM ${this.quotedSchema}.project_metadata WHERE key = $1 FOR UPDATE`,
          [cleanKey]
        );
        const current = res.rows[0]?.value ?? null;
        let permitted = false;
        try {
          permitted = allow(current);
        } catch (cbErr) {
          callbackFailed = true;
          callbackErr = cbErr;
          throw cbErr;
        }
        if (!permitted) return false;

        await tx.query(
          `INSERT INTO ${this.quotedSchema}.project_metadata (key, value, updated_at)
           VALUES ($1, $2, $3)
           ON CONFLICT (key) DO UPDATE SET
             value = EXCLUDED.value,
             updated_at = EXCLUDED.updated_at`,
          [cleanKey, cleanNext, Date.now()]
        );
        return true;
      });
      if (updated) {
        this.invalidateMetadataCacheKey(cleanKey);
      }
      return updated;
    } catch (err) {
      if (callbackFailed) throw callbackErr;
      throw asPostgresBackendError(err);
    }
  }

  async stampMetadataAtomic(
    entries: Record<string, string>,
    guard?: { key: string; expect: (current: string | null) => boolean }
  ): Promise<boolean> {
    this.assertOpen();
    let callbackFailed = false;
    let callbackErr: unknown;

    const cleanPairs = Object.entries(entries).map(
      ([k, v]) => [stripNullBytes(k), stripNullBytes(v)] as const
    );

    try {
      const committed = await withPgTransaction(this.pool, async (tx) => {
        if (guard) {
          const guardKey = stripNullBytes(guard.key);
          await tx.query('SELECT pg_advisory_xact_lock($1::int, hashtext($2::text))', [
            PG_META_CAS_LOCK_NAMESPACE,
            `${this.schemaName}:${guardKey}`,
          ]);
          const res = await tx.query<{ value: string }>(
            `SELECT value FROM ${this.quotedSchema}.project_metadata WHERE key = $1 FOR UPDATE`,
            [guardKey]
          );
          const current = res.rows[0]?.value ?? null;
          let ok = false;
          try {
            ok = guard.expect(current);
          } catch (cbErr) {
            callbackFailed = true;
            callbackErr = cbErr;
            throw cbErr;
          }
          if (!ok) return false;
        }

        if (cleanPairs.length > 0) {
          const byKey = new Map<string, string>();
          for (const [k, v] of cleanPairs) byKey.set(k, v);
          const sortedEntries = [...byKey.entries()].sort((a, b) =>
            comparePgCCollation(a[0], b[0])
          );
          const keys = sortedEntries.map(([k]) => k);
          const vals = sortedEntries.map(([, v]) => v);
          const now = Date.now();
          const stamps = keys.map(() => now);
          await tx.query(
            `INSERT INTO ${this.quotedSchema}.project_metadata (key, value, updated_at)
             SELECT * FROM unnest($1::text[], $2::text[], $3::bigint[])
             ON CONFLICT (key) DO UPDATE SET
               value = EXCLUDED.value,
               updated_at = EXCLUDED.updated_at`,
            [keys, vals, stamps]
          );
        }
        return true;
      });

      if (committed) {
        for (const [k] of cleanPairs) this.invalidateMetadataCacheKey(k);
      }
      return committed;
    } catch (err) {
      if (callbackFailed) throw callbackErr;
      throw asPostgresBackendError(err);
    }
  }

  async getSegmentNameCounts(segments: string[]): Promise<Map<string, number>> {
    this.assertOpen();
    if (segments.length === 0) return new Map();
    const unique = [...new Set(segments.map(stripNullBytes))];
    const rows = await this.q<{ segment: string; n: number }>(
      `SELECT segment, COUNT(*) AS n
       FROM ${this.quotedSchema}.name_segment_vocab
       WHERE segment = ANY($1::text[])
       GROUP BY segment`,
      [unique]
    );
    return new Map(rows.map((r) => [r.segment, Number(r.n)]));
  }

  async getSegmentCoOccurrence(
    variants: Array<{ segment: string; word: string }>,
    minWords: number,
    limit: number
  ): Promise<Array<{ name: string; matches: number }>> {
    this.assertOpen();
    if (variants.length === 0) return [];
    const seen = new Set<string>();
    const segs: string[] = [];
    const words: string[] = [];
    for (const v of variants) {
      const s = stripNullBytes(v.segment);
      const w = stripNullBytes(v.word);
      const key = `${s}\0${w}`;
      if (seen.has(key)) continue;
      seen.add(key);
      segs.push(s);
      words.push(w);
    }
    const rows = await this.q<{ name: string; matches: number }>(
      `SELECT v.name AS name, COUNT(DISTINCT m.word) AS matches
       FROM ${this.quotedSchema}.name_segment_vocab v
       JOIN unnest($1::text[], $2::text[]) AS m(segment, word) ON v.segment = m.segment
       GROUP BY v.name
       HAVING COUNT(DISTINCT m.word) >= $3::int
       ORDER BY matches DESC, char_length(v.name) ASC, v.name ASC
       LIMIT $4::int`,
      [segs, words, Math.max(1, Math.trunc(minWords)), Math.max(0, Math.trunc(limit))]
    );
    return rows.map((r) => ({ name: r.name, matches: Number(r.matches) }));
  }

  async getNamesForSegment(segment: string, limit: number): Promise<string[]> {
    const rows = await this.q<{ name: string }>(
      `SELECT name
       FROM ${this.quotedSchema}.name_segment_vocab
       WHERE segment = $1
       ORDER BY char_length(name) ASC, name ASC
       LIMIT $2::int`,
      [stripNullBytes(segment), Math.max(0, Math.trunc(limit))]
    );
    return rows.map((r) => r.name);
  }

  async getDistinctNodeNames(limit: number, offset: number): Promise<string[]> {
    const rows = await this.q<{ name: string }>(
      `SELECT DISTINCT name
       FROM ${this.quotedSchema}.nodes
       WHERE kind NOT IN ('file', 'import')
       ORDER BY name ASC
       LIMIT $1::int OFFSET $2::int`,
      [Math.max(0, Math.trunc(limit)), Math.max(0, Math.trunc(offset))]
    );
    return rows.map((r) => r.name);
  }

  // ===========================================================================
  // Columnar UNNEST bulk writes & deletes (`REQ-PAR-05`)
  // ===========================================================================

  private static nodeToRow(node: Node, fileSeq: number): PgNodeWriteRow {
    return {
      id: stripNullBytes(node.id),
      kind: stripNullBytes(node.kind),
      name: clampIndexedString(node.name, 2000),
      qualified_name: clampIndexedString(node.qualifiedName, 4000),
      file_path: clampIndexedString(node.filePath, 2000),
      language: stripNullBytes(node.language),
      start_line: Math.trunc(node.startLine),
      end_line: Math.trunc(node.endLine),
      start_column: Math.trunc(node.startColumn),
      end_column: Math.trunc(node.endColumn),
      docstring: stripNullBytesNullable(node.docstring),
      signature: stripNullBytesNullable(node.signature),
      visibility: stripNullBytesNullable(node.visibility),
      is_exported: node.isExported === true,
      is_async: node.isAsync === true,
      is_static: node.isStatic === true,
      is_abstract: node.isAbstract === true,
      decorators: node.decorators ? stringifyPgJson(node.decorators) : null,
      type_parameters: node.typeParameters ? stringifyPgJson(node.typeParameters) : null,
      return_type: stripNullBytesNullable(node.returnType),
      file_seq: Math.trunc(fileSeq),
      updated_at: Math.trunc(node.updatedAt ?? Date.now()),
    };
  }

  static vocabRowsForNode(
    node: Pick<Node, 'name' | 'kind'>
  ): Array<{ segment: string; name: string }> {
    if (node.kind === 'file' || node.kind === 'import') return [];
    const name = clampIndexedString(node.name, 2000);
    return splitIdentifierSegments(name).map((segment) => ({
      segment: stripNullBytes(segment),
      name,
    }));
  }

  private static edgeToRow(edge: Edge, sourceFilePath?: string): PgEdgeWriteRow {
    const sfp = sourceFilePath ?? edge.sourceFilePath;
    if (!sfp) {
      throw new Error(`edge ${edge.source}→${edge.target} (${edge.kind}) has no source file path`);
    }
    return {
      id: stripNullBytes(edge.source),
      target: stripNullBytes(edge.target),
      kind: stripNullBytes(edge.kind),
      line_key: Math.trunc(edge.line ?? -1),
      col_key: Math.trunc(edge.column ?? -1),
      line: edge.line == null ? null : Math.trunc(edge.line),
      col: edge.column == null ? null : Math.trunc(edge.column),
      provenance: stripNullBytesNullable(edge.provenance),
      metadata: edge.metadata ? stringifyPgJson(edge.metadata) : null,
      source_file_path: clampIndexedString(sfp, 2000),
    };
  }

  private static edgeKeyOf(row: PgEdgeWriteRow): string {
    return `${row.id}\0${row.target}\0${row.kind}\0${row.line_key}\0${row.col_key}`;
  }

  static deterministicRefId(ref: UnresolvedReference, dupOrdinal = 0): string {
    const d = createHash('sha256')
      .update(stripNullBytes(ref.filePath ?? ''))
      .update('\0')
      .update(stripNullBytes(ref.fromNodeId))
      .update('\0')
      .update(stripNullBytes(ref.referenceName))
      .update('\0')
      .update(stripNullBytes(ref.referenceKind))
      .update('\0')
      .update(String(Math.trunc(ref.line)))
      .update('\0')
      .update(String(Math.trunc(ref.column)))
      .update('\0')
      .update(String(dupOrdinal))
      .digest();
    d[6] = (d[6]! & 0x0f) | 0x80;
    d[8] = (d[8]! & 0x3f) | 0x80;
    const hex = d.subarray(0, 16).toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
  }

  private refToRow(ref: UnresolvedReference, dupOrdinal = 0): PgRefWriteRow {
    return {
      ref_id: PostgresGraphStore.deterministicRefId(ref, dupOrdinal),
      seq: this.refSeq++,
      from_node_id: stripNullBytes(ref.fromNodeId),
      reference_name: clampIndexedString(ref.referenceName, 2000),
      reference_kind: stripNullBytes(ref.referenceKind),
      line: Math.trunc(ref.line),
      col: Math.trunc(ref.column),
      candidates: ref.candidates ? stringifyPgJson(ref.candidates) : null,
      file_path: clampIndexedString(ref.filePath ?? '', 2000),
      language: stripNullBytes(ref.language ?? 'unknown'),
      status: stripNullBytes((ref as { status?: string }).status ?? 'pending'),
      name_tail: clampIndexedString((ref as { nameTail?: string }).nameTail ?? '', 2000),
    };
  }

  private async upsertNodeRows(
    tx: PgTransactionClient,
    rows: PgNodeWriteRow[],
    maxBytes: number
  ): Promise<void> {
    const chunks = chunkRowsByByteBudget(rows, WRITE_ROW_CHUNK, maxBytes, estimateNodeWriteRowBytes);
    for (const s of chunks) {
      // 22 bind parameters total (regardless of row count).
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.nodes (
           id, kind, name, qualified_name, file_path, language,
           start_line, end_line, start_column, end_column,
           docstring, signature, visibility,
           is_exported, is_async, is_static, is_abstract,
           decorators, type_parameters, return_type,
           file_seq, updated_at
         )
         SELECT * FROM unnest(
           $1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[],
           $7::bigint[], $8::bigint[], $9::bigint[], $10::bigint[],
           $11::text[], $12::text[], $13::text[],
           $14::boolean[], $15::boolean[], $16::boolean[], $17::boolean[],
           $18::text[], $19::text[], $20::text[],
           $21::bigint[], $22::bigint[]
         )
         ON CONFLICT (id) DO UPDATE SET
           kind = EXCLUDED.kind,
           name = EXCLUDED.name,
           qualified_name = EXCLUDED.qualified_name,
           file_path = EXCLUDED.file_path,
           language = EXCLUDED.language,
           start_line = EXCLUDED.start_line,
           end_line = EXCLUDED.end_line,
           start_column = EXCLUDED.start_column,
           end_column = EXCLUDED.end_column,
           docstring = EXCLUDED.docstring,
           signature = EXCLUDED.signature,
           visibility = EXCLUDED.visibility,
           is_exported = EXCLUDED.is_exported,
           is_async = EXCLUDED.is_async,
           is_static = EXCLUDED.is_static,
           is_abstract = EXCLUDED.is_abstract,
           decorators = EXCLUDED.decorators,
           type_parameters = EXCLUDED.type_parameters,
           return_type = EXCLUDED.return_type,
           file_seq = EXCLUDED.file_seq,
           updated_at = EXCLUDED.updated_at`,
        [
          s.map((r) => r.id),
          s.map((r) => r.kind),
          s.map((r) => r.name),
          s.map((r) => r.qualified_name),
          s.map((r) => r.file_path),
          s.map((r) => r.language),
          s.map((r) => r.start_line),
          s.map((r) => r.end_line),
          s.map((r) => r.start_column),
          s.map((r) => r.end_column),
          s.map((r) => r.docstring),
          s.map((r) => r.signature),
          s.map((r) => r.visibility),
          s.map((r) => r.is_exported),
          s.map((r) => r.is_async),
          s.map((r) => r.is_static),
          s.map((r) => r.is_abstract),
          s.map((r) => r.decorators),
          s.map((r) => r.type_parameters),
          s.map((r) => r.return_type),
          s.map((r) => r.file_seq),
          s.map((r) => r.updated_at),
        ]
      );
    }
  }

  private async upsertVocabRows(
    tx: PgTransactionClient,
    rows: Array<{ segment: string; name: string }>,
    maxBytes: number
  ): Promise<void> {
    const chunks = chunkRowsByByteBudget(
      rows,
      VOCAB_ROW_CHUNK,
      maxBytes,
      (r) => 32 + Buffer.byteLength(r.segment, 'utf8') + Buffer.byteLength(r.name, 'utf8')
    );
    for (const s of chunks) {
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.name_segment_vocab (segment, name)
         SELECT * FROM unnest($1::text[], $2::text[])
         ON CONFLICT (segment, name) DO NOTHING`,
        [s.map((r) => r.segment), s.map((r) => r.name)]
      );
    }
  }

  private async upsertRefRows(
    tx: PgTransactionClient,
    rows: PgRefWriteRow[],
    maxBytes: number
  ): Promise<void> {
    const chunks = chunkRowsByByteBudget(rows, WRITE_ROW_CHUNK, maxBytes, estimateRefWriteRowBytes);
    for (const s of chunks) {
      // 12 bind parameters total.
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.unresolved_refs (
           ref_id, seq, from_node_id, reference_name, reference_kind,
           line, col, candidates, file_path, language, status, name_tail
         )
         SELECT * FROM unnest(
           $1::text[], $2::bigint[], $3::text[], $4::text[], $5::text[],
           $6::bigint[], $7::bigint[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[]
         )
         ON CONFLICT (ref_id) DO UPDATE SET
           seq = EXCLUDED.seq,
           from_node_id = EXCLUDED.from_node_id,
           reference_name = EXCLUDED.reference_name,
           reference_kind = EXCLUDED.reference_kind,
           line = EXCLUDED.line,
           col = EXCLUDED.col,
           candidates = EXCLUDED.candidates,
           file_path = EXCLUDED.file_path,
           language = EXCLUDED.language,
           status = EXCLUDED.status,
           name_tail = EXCLUDED.name_tail`,
        [
          s.map((r) => r.ref_id),
          s.map((r) => r.seq),
          s.map((r) => r.from_node_id),
          s.map((r) => r.reference_name),
          s.map((r) => r.reference_kind),
          s.map((r) => r.line),
          s.map((r) => r.col),
          s.map((r) => r.candidates),
          s.map((r) => r.file_path),
          s.map((r) => r.language),
          s.map((r) => r.status),
          s.map((r) => r.name_tail),
        ]
      );
    }
  }

  private async upsertEdgeRows(
    tx: PgTransactionClient,
    rows: PgEdgeWriteRow[],
    maxBytes: number
  ): Promise<void> {
    const chunks = chunkRowsByByteBudget(
      rows,
      WRITE_ROW_CHUNK,
      maxBytes,
      estimateEdgeWriteRowBytes
    );
    for (const s of chunks) {
      // 10 bind parameters total.
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.edges (
           id, target, kind, line_key, col_key,
           line, col, provenance, metadata, source_file_path
         )
         SELECT * FROM unnest(
           $1::text[], $2::text[], $3::text[], $4::bigint[], $5::bigint[],
           $6::bigint[], $7::bigint[], $8::text[], $9::text[], $10::text[]
         )
         ON CONFLICT (id, target, kind, line_key, col_key) DO UPDATE SET
           line = EXCLUDED.line,
           col = EXCLUDED.col,
           provenance = EXCLUDED.provenance,
           metadata = EXCLUDED.metadata,
           source_file_path = EXCLUDED.source_file_path`,
        [
          s.map((r) => r.id),
          s.map((r) => r.target),
          s.map((r) => r.kind),
          s.map((r) => r.line_key),
          s.map((r) => r.col_key),
          s.map((r) => r.line),
          s.map((r) => r.col),
          s.map((r) => r.provenance),
          s.map((r) => r.metadata),
          s.map((r) => r.source_file_path),
        ]
      );
    }
  }

  private async upsertFileRows(
    tx: PgTransactionClient,
    rows: PgFileWriteRow[],
    maxBytes: number
  ): Promise<void> {
    const chunks = chunkRowsByByteBudget(
      rows,
      WRITE_ROW_CHUNK,
      maxBytes,
      estimateFileWriteRowBytes
    );
    for (const s of chunks) {
      // 10 bind parameters total.
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.files (
           path, content_hash, scip_doc_hash, extractor_version, language,
           size, modified_at, indexed_at, node_count, errors
         )
         SELECT * FROM unnest(
           $1::text[], $2::text[], $3::text[], $4::text[], $5::text[],
           $6::bigint[], $7::bigint[], $8::bigint[], $9::bigint[], $10::text[]
         )
         ON CONFLICT (path) DO UPDATE SET
           content_hash = EXCLUDED.content_hash,
           scip_doc_hash = EXCLUDED.scip_doc_hash,
           extractor_version = EXCLUDED.extractor_version,
           language = EXCLUDED.language,
           size = EXCLUDED.size,
           modified_at = EXCLUDED.modified_at,
           indexed_at = EXCLUDED.indexed_at,
           node_count = EXCLUDED.node_count,
           errors = EXCLUDED.errors`,
        [
          s.map((r) => r.path),
          s.map((r) => r.content_hash),
          s.map((r) => r.scip_doc_hash),
          s.map((r) => r.extractor_version),
          s.map((r) => r.language),
          s.map((r) => r.size),
          s.map((r) => r.modified_at),
          s.map((r) => r.indexed_at),
          s.map((r) => r.node_count),
          s.map((r) => r.errors),
        ]
      );
    }
  }

  async storeFileBundles(
    bundles: Array<{
      nodes: Node[];
      edges: Edge[];
      refs: UnresolvedReference[];
      file: FileRecord;
    }>
  ): Promise<void> {
    this.assertOpen();
    if (bundles.length === 0) return;
    this.invalidateCaches();

    // Deduplicate intra-batch by PK on every table before UNNEST (SQLSTATE 21000
    // proof), and scope `refTupleCounts` per storeFileBundles call identically
    // to `SpannerStore.storeFileBundles`.
    const nodesById = new Map<string, PgNodeWriteRow>();
    const vocabByKey = new Map<string, { segment: string; name: string }>();
    const refsById = new Map<string, PgRefWriteRow>();
    const edgesByKey = new Map<string, PgEdgeWriteRow>();
    const filesByPath = new Map<string, PgFileWriteRow>();
    const refTupleCounts = new Map<string, number>();

    for (const bundle of bundles) {
      bundle.nodes.forEach((node, idx) => {
        const nodeRow = PostgresGraphStore.nodeToRow(node, idx);
        nodesById.set(nodeRow.id, nodeRow);
        for (const vRow of PostgresGraphStore.vocabRowsForNode(node)) {
          const vKey = `${vRow.segment}\0${vRow.name}`;
          if (!vocabByKey.has(vKey)) vocabByKey.set(vKey, vRow);
        }
      });

      for (const ref of bundle.refs) {
        const sig =
          `${stripNullBytes(ref.filePath ?? '')}\0${stripNullBytes(ref.fromNodeId)}\0` +
          `${stripNullBytes(ref.referenceName)}\0${stripNullBytes(ref.referenceKind)}\0` +
          `${Math.trunc(ref.line)}\0${Math.trunc(ref.column)}`;
        const dupOrdinal = refTupleCounts.get(sig) ?? 0;
        refTupleCounts.set(sig, dupOrdinal + 1);
        const refRow = this.refToRow(ref, dupOrdinal);
        refsById.set(refRow.ref_id, refRow);
      }

      const bundlePath = bundle.file.path;
      for (const edge of bundle.edges) {
        const edgeRow = PostgresGraphStore.edgeToRow(edge, bundlePath);
        const eKey = PostgresGraphStore.edgeKeyOf(edgeRow);
        if (!edgesByKey.has(eKey)) {
          edgesByKey.set(eKey, edgeRow);
        }
      }

      const clampedPath = clampIndexedString(bundle.file.path, 2000);
      filesByPath.set(clampedPath, {
        path: clampedPath,
        content_hash: stripNullBytes(bundle.file.contentHash),
        scip_doc_hash: stripNullBytesNullable(bundle.file.scipDocHash),
        extractor_version: stripNullBytesNullable(bundle.file.extractorVersion),
        language: stripNullBytes(bundle.file.language),
        size: Math.trunc(bundle.file.size),
        modified_at: Math.trunc(bundle.file.modifiedAt),
        indexed_at: Math.trunc(bundle.file.indexedAt),
        node_count: Math.trunc(bundle.file.nodeCount ?? bundle.nodes.length),
        errors: bundle.file.errors ? stringifyPgJson(bundle.file.errors) : null,
      });
    }

    // Deterministically sort all row batches in `COLLATE "C"` primary-key order
    // so concurrent sharded workers never deadlock on overlapping rows (`name_segment_vocab`, etc.).
    const nodeRows = [...nodesById.values()].sort((a, b) => comparePgCCollation(a.id, b.id));
    const vocabRows = [...vocabByKey.values()].sort(
      (a, b) => comparePgCCollation(a.segment, b.segment) || comparePgCCollation(a.name, b.name)
    );
    const refRows = [...refsById.values()].sort((a, b) =>
      comparePgCCollation(a.ref_id, b.ref_id)
    );
    const edgeRows = [...edgesByKey.values()].sort(compareEdgeWriteRowsByPk);
    const fileRows = [...filesByPath.values()].sort((a, b) =>
      comparePgCCollation(a.path, b.path)
    );
    const maxBytes = resolvePgUnnestByteBudget();

    try {
      await withPgTransientRetry(() =>
        withPgTransaction(this.pool, async (tx) => {
          // Stage 1: nodes, segment vocab, and unresolved refs (must precede edges FK).
          if (nodeRows.length > 0) await this.upsertNodeRows(tx, nodeRows, maxBytes);
          if (vocabRows.length > 0) await this.upsertVocabRows(tx, vocabRows, maxBytes);
          if (refRows.length > 0) await this.upsertRefRows(tx, refRows, maxBytes);
          // Stage 2: edges (references nodes(id) ON DELETE CASCADE).
          if (edgeRows.length > 0) await this.upsertEdgeRows(tx, edgeRows, maxBytes);
          // Stage 3: files receipt markers last.
          if (fileRows.length > 0) await this.upsertFileRows(tx, fileRows, maxBytes);
        })
      );
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async deleteFiles(filePaths: string[]): Promise<void> {
    this.assertOpen();
    if (filePaths.length === 0) return;
    this.invalidateCaches();

    const uniquePaths = [...new Set(filePaths.map((p) => clampIndexedString(p, 2000)))].sort(
      comparePgCCollation
    );

    try {
      for (let i = 0; i < uniquePaths.length; i += DELETE_PATH_CHUNK) {
        const chunkPaths = uniquePaths.slice(i, i + DELETE_PATH_CHUNK);
        await withPgTransientRetry(() =>
          withPgTransaction(this.pool, async (tx) => {
            // 1. Delete incoming cross-file edges pointing into doomed nodes
            //    (outgoing edges cascade automatically when `nodes` are deleted).
            await tx.query(
              `DELETE FROM ${this.quotedSchema}.edges e
               USING ${this.quotedSchema}.nodes tgt
               WHERE e.target = tgt.id
                 AND tgt.file_path = ANY($1::text[])`,
              [chunkPaths]
            );
            // 2. Delete nodes (cascades outgoing edges) and unresolved_refs.
            await tx.query(
              `DELETE FROM ${this.quotedSchema}.nodes
               WHERE file_path = ANY($1::text[])`,
              [chunkPaths]
            );
            await tx.query(
              `DELETE FROM ${this.quotedSchema}.unresolved_refs
               WHERE file_path = ANY($1::text[])`,
              [chunkPaths]
            );
            // 3. Delete files receipt markers last (cascades file_contents).
            await tx.query(
              `DELETE FROM ${this.quotedSchema}.files
               WHERE path = ANY($1::text[])`,
              [chunkPaths]
            );
          })
        );
      }
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async insertEdges(edges: Edge[]): Promise<number> {
    this.assertOpen();
    if (edges.length === 0) return 0;

    const edgesByKey = new Map<string, PgEdgeWriteRow>();
    for (const edge of edges) {
      const row = PostgresGraphStore.edgeToRow(edge);
      const key = PostgresGraphStore.edgeKeyOf(row);
      if (!edgesByKey.has(key)) {
        edgesByKey.set(key, row);
      }
    }
    const deduped = [...edgesByKey.values()].sort(compareEdgeWriteRowsByPk);
    const maxBytes = resolvePgUnnestByteBudget();

    try {
      await withPgTransientRetry(() =>
        withPgTransaction(this.pool, async (tx) => {
          await this.upsertEdgeRows(tx, deduped, maxBytes);
        })
      );
    } catch (err) {
      throw asPostgresBackendError(err);
    }
    return deduped.length;
  }

  async getUnresolvedRefs(
    afterSeq = -1,
    limit = 1000,
    afterRefId?: string
  ): Promise<Array<UnresolvedReference & { refId: string; seq: number }>> {
    const seqFloor = Math.trunc(afterSeq);
    const lim = Math.max(0, Math.trunc(limit));
    const cleanAfterRefId = afterRefId !== undefined ? stripNullBytes(afterRefId) : null;

    const rows = await this.q<{
      ref_id: string;
      seq: number;
      from_node_id: string;
      reference_name: string;
      reference_kind: string;
      line: number;
      col: number;
      candidates: string | null;
      file_path: string;
      language: string;
    }>(
      `SELECT ref_id, seq, from_node_id, reference_name, reference_kind,
              line, col, candidates, file_path, language
       FROM ${this.quotedSchema}.unresolved_refs
       WHERE status = 'pending'
         AND (
           CASE
             WHEN $2::text IS NULL THEN seq > $1::bigint
             ELSE (seq > $1::bigint OR (seq = $1::bigint AND ref_id > $2::text))
           END
         )
       ORDER BY seq ASC, ref_id ASC
       LIMIT $3::int`,
      [seqFloor, cleanAfterRefId, lim]
    );
    return rows.map((r) => ({
      refId: r.ref_id,
      seq: Number(r.seq),
      fromNodeId: r.from_node_id,
      referenceName: r.reference_name,
      referenceKind: r.reference_kind as UnresolvedReference['referenceKind'],
      line: Number(r.line),
      column: Number(r.col),
      candidates: r.candidates ? safeJsonParse(r.candidates, undefined) : undefined,
      filePath: r.file_path,
      language: r.language as Language,
    }));
  }

  async deleteRefsByIds(refIds: string[]): Promise<void> {
    this.assertOpen();
    if (refIds.length === 0) return;
    const unique = [...new Set(refIds.map(stripNullBytes))].sort(comparePgCCollation);
    try {
      for (let i = 0; i < unique.length; i += WRITE_ROW_CHUNK) {
        const slice = unique.slice(i, i + WRITE_ROW_CHUNK);
        await withPgTransientRetry(() =>
          this.pool.query(
            `DELETE FROM ${this.quotedSchema}.unresolved_refs
             WHERE ref_id = ANY($1::text[])`,
            [slice]
          )
        );
      }
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async markRefsFailedByIds(
    refs: Array<{ refId: string; referenceName: string }>
  ): Promise<void> {
    this.assertOpen();
    if (refs.length === 0) return;

    const tailById = new Map<string, string>();
    for (const { refId, referenceName } of refs) {
      tailById.set(
        stripNullBytes(refId),
        clampIndexedString(extractPgReferenceNameTail(referenceName), 2000)
      );
    }
    const entries = [...tailById.entries()].sort((a, b) => comparePgCCollation(a[0], b[0]));

    try {
      await withPgTransientRetry(() =>
        withPgTransaction(this.pool, async (tx) => {
          for (let i = 0; i < entries.length; i += WRITE_ROW_CHUNK) {
            const slice = entries.slice(i, i + WRITE_ROW_CHUNK);
            await tx.query(
              `UPDATE ${this.quotedSchema}.unresolved_refs AS u
               SET status = 'failed',
                   name_tail = v.name_tail
               FROM unnest($1::text[], $2::text[]) AS v(ref_id, name_tail)
               WHERE u.ref_id = v.ref_id`,
              [slice.map(([id]) => id), slice.map(([, tail]) => tail)]
            );
          }
        })
      );
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  // ===========================================================================
  // Server-side graph traversal & aggregations (`REQ-ISO-05`, `ARCHITECTURE.md` §3.2)
  // ===========================================================================

  async gqlNeighborhoodIdsMulti(ids: string[]): Promise<string[]> {
    this.assertOpen();
    if (ids.length === 0) return [];
    const uniqueSeeds = [...new Set(ids.map(stripNullBytes))];
    const rows = await this.q<{ id: string }>(
      `WITH seeds AS (
         SELECT DISTINCT unnest($1::text[]) AS id
       ),
       hop1 AS (
         SELECT e.target AS id
         FROM ${this.quotedSchema}.edges e
         JOIN seeds s ON e.id = s.id
         UNION
         SELECT e.id AS id
         FROM ${this.quotedSchema}.edges e
         JOIN seeds s ON e.target = s.id
       ),
       hop2 AS (
         SELECT e.target AS id
         FROM ${this.quotedSchema}.edges e
         JOIN hop1 h ON e.id = h.id
         UNION
         SELECT e.id AS id
         FROM ${this.quotedSchema}.edges e
         JOIN hop1 h ON e.target = h.id
       )
       SELECT id FROM seeds
       UNION
       SELECT id FROM hop1
       UNION
       SELECT id FROM hop2`,
      [uniqueSeeds]
    );
    const out = new Set<string>(ids);
    for (const r of rows) out.add(r.id);
    return [...out];
  }

  async gqlNeighborhoodIds(id: string): Promise<string[]> {
    const clean = stripNullBytes(id);
    const all = await this.gqlNeighborhoodIdsMulti([clean]);
    return all.filter((nid) => nid !== id && nid !== clean);
  }

  async gqlImplementerCounts(ids: string[]): Promise<Map<string, number>> {
    this.assertOpen();
    if (ids.length === 0) return new Map();
    const unique = [...new Set(ids.map(stripNullBytes))];
    const rows = await this.q<{ node: string; c: number }>(
      `SELECT target AS node, COUNT(*) AS c
       FROM ${this.quotedSchema}.edges
       WHERE target = ANY($1::text[])
         AND kind IN ('implements', 'extends')
       GROUP BY target`,
      [unique]
    );
    return new Map(rows.map((r) => [r.node, Number(r.c)]));
  }

  async gqlSupertypeImplCounts(
    ids: string[]
  ): Promise<Array<{ node: string; supertype: string; implementers: number }>> {
    this.assertOpen();
    if (ids.length === 0) return [];
    const unique = [...new Set(ids.map(stripNullBytes))];
    const rows = await this.q<{ node: string; supertype: string; implementers: number }>(
      `SELECT e.id AS node,
              e.target AS supertype,
              (SELECT COUNT(*)
                 FROM ${this.quotedSchema}.edges i
                WHERE i.target = e.target
                  AND i.kind IN ('implements', 'extends')) AS implementers
       FROM ${this.quotedSchema}.edges e
       WHERE e.id = ANY($1::text[])
         AND e.kind IN ('implements', 'extends')`,
      [unique]
    );
    return rows.map((r) => ({
      node: r.node,
      supertype: r.supertype,
      implementers: Number(r.implementers),
    }));
  }

  async gqlSynthEdges(
    ids: string[],
    limit = 64
  ): Promise<Array<Edge & { sourceName: string; targetName: string }>> {
    this.assertOpen();
    if (ids.length === 0) return [];
    const unique = [...new Set(ids.map(stripNullBytes))];
    const rows = await this.q<PgEdgeRow & { source_name: string; target_name: string }>(
      `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata,
              src.name AS source_name, tgt.name AS target_name
       FROM ${this.quotedSchema}.edges e
       JOIN ${this.quotedSchema}.nodes src ON src.id = e.id
       JOIN ${this.quotedSchema}.nodes tgt ON tgt.id = e.target
       WHERE e.provenance = 'heuristic'
         AND (e.id = ANY($1::text[]) OR e.target = ANY($1::text[]))
         AND e.kind IN ('calls', 'references', 'imports', 'instantiates')
       ORDER BY e.id ASC, e.kind ASC, e.target ASC, e.line_key ASC, e.col_key ASC
       LIMIT $2::int`,
      [unique, Math.max(0, Math.trunc(limit))]
    );
    return rows.map((r) => ({
      ...rowToEdge(r),
      sourceName: r.source_name,
      targetName: r.target_name,
    }));
  }

  async gqlHeuristicTouchIds(ids: string[]): Promise<Set<string>> {
    this.assertOpen();
    if (ids.length === 0) return new Set();
    const unique = [...new Set(ids.map(stripNullBytes))];
    const rows = await this.q<{ nid: string }>(
      `SELECT DISTINCT CASE WHEN e.id = ANY($1::text[]) THEN e.id ELSE e.target END AS nid
       FROM ${this.quotedSchema}.edges e
       WHERE (e.id = ANY($1::text[]) OR e.target = ANY($1::text[]))
         AND e.provenance = 'heuristic'
         AND e.kind IN ('calls', 'references', 'imports', 'instantiates')`,
      [unique]
    );
    return new Set(rows.map((r) => r.nid));
  }

  /**
   * Polynomial `O(V + E)` level-wise BFS directed reachability closure with
   * transaction-local `statement_timeout` (`SET LOCAL`-equivalent `set_config(..., true)`).
   * Visits each reachable node at most once so dense diamond/hub graphs never
   * suffer exponential `UNION ALL` simple-path enumeration.
   */
  async gqlDirectedClosureIds(
    id: string,
    direction: 'outgoing' | 'incoming',
    kinds: EdgeKind[],
    maxDepth: number
  ): Promise<string[]> {
    this.assertOpen();
    const depthCap = Math.trunc(maxDepth);
    if (depthCap <= 0 || kinds.length === 0) return [];
    const anchor = stripNullBytes(id);
    const timeoutSetting = `${resolvePgGqlTimeoutMs()}ms`;

    try {
      return await withPgTransaction(
        this.pool,
        async (tx) => {
          await tx.query("SELECT set_config('statement_timeout', $1::text, true)", [
            timeoutSetting,
          ]);
          const visited = new Set<string>();
          let frontier: string[] = [anchor];

          for (let depth = 1; depth <= depthCap && frontier.length > 0; depth++) {
            const res =
              direction === 'outgoing'
                ? await tx.query<{ id: string }>(
                    `SELECT DISTINCT e.target AS id
                     FROM ${this.quotedSchema}.edges e
                     WHERE e.id = ANY($1::text[])
                       AND e.kind = ANY($2::text[])`,
                    [frontier, kinds]
                  )
                : await tx.query<{ id: string }>(
                    `SELECT DISTINCT e.id AS id
                     FROM ${this.quotedSchema}.edges e
                     WHERE e.target = ANY($1::text[])
                       AND e.kind = ANY($2::text[])`,
                    [frontier, kinds]
                  );

            const nextFrontier: string[] = [];
            for (const row of res.rows) {
              if (!visited.has(row.id)) {
                visited.add(row.id);
                nextFrontier.push(row.id);
              }
            }
            frontier = nextFrontier;
          }

          return [...visited];
        },
        { readOnly: true }
      );
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  /**
   * Polynomial `O(|seeds| * (V + E))` level-wise shortest-path witness search
   * (`1..7` hops over `calls` edges, `seed <> sink`) with transaction-local
   * `statement_timeout`. Each `(seed, node)` pair is visited at most once and
   * reconstructs deterministic shortest witness `pathIds`.
   */
  async gqlFlowWitnessesMulti(
    seedIds: string[],
    sinkIds: string[]
  ): Promise<Map<string, Array<{ sink: string; hops: number; pathIds: string[] }>>> {
    this.assertOpen();
    const out = new Map<string, Array<{ sink: string; hops: number; pathIds: string[] }>>();
    for (const id of seedIds) out.set(id, []);
    if (seedIds.length === 0 || sinkIds.length === 0) return out;

    const cleanSeeds = [...new Set(seedIds.map(stripNullBytes))];
    const sinkSet = new Set<string>(sinkIds.map(stripNullBytes));
    const timeoutSetting = `${resolvePgGqlTimeoutMs()}ms`;

    const parentBySeed = new Map<string, Map<string, string>>();
    const witnessesBySeed = new Map<
      string,
      Array<{ sink: string; hops: number; pathIds: string[] }>
    >();
    let activePairs: Array<{ seed: string; node: string }> = [];

    for (const s of cleanSeeds) {
      parentBySeed.set(s, new Map([[s, '']]));
      witnessesBySeed.set(s, []);
      activePairs.push({ seed: s, node: s });
    }

    const reconstructPath = (seed: string, target: string, parentMap: Map<string, string>): string[] => {
      const rev: string[] = [target];
      let curr = target;
      while (curr !== seed) {
        const prev = parentMap.get(curr);
        if (!prev) break;
        rev.push(prev);
        curr = prev;
      }
      rev.reverse();
      return rev;
    };

    try {
      await withPgTransaction(
        this.pool,
        async (tx) => {
          await tx.query("SELECT set_config('statement_timeout', $1::text, true)", [
            timeoutSetting,
          ]);

          for (let hop = 1; hop <= 7 && activePairs.length > 0; hop++) {
            const frontierNodes = [...new Set(activePairs.map((p) => p.node))];
            const res = await tx.query<{ src: string; dst: string }>(
              `SELECT DISTINCT e.id AS src, e.target AS dst
               FROM ${this.quotedSchema}.edges e
               WHERE e.id = ANY($1::text[])
                 AND e.kind = 'calls'
                 AND e.id <> e.target`,
              [frontierNodes]
            );
            if (res.rows.length === 0) break;

            const adj = new Map<string, string[]>();
            for (const row of res.rows) {
              let list = adj.get(row.src);
              if (!list) {
                list = [];
                adj.set(row.src, list);
              }
              list.push(row.dst);
            }
            for (const list of adj.values()) {
              list.sort(comparePgCCollation);
            }

            const nextPairs: Array<{ seed: string; node: string }> = [];
            for (const { seed, node } of activePairs) {
              const neighbors = adj.get(node);
              if (!neighbors) continue;
              const parentMap = parentBySeed.get(seed)!;
              for (const dst of neighbors) {
                if (parentMap.has(dst)) continue;
                parentMap.set(dst, node);
                nextPairs.push({ seed, node: dst });
                if (sinkSet.has(dst)) {
                  witnessesBySeed.get(seed)!.push({
                    sink: dst,
                    hops: hop,
                    pathIds: reconstructPath(seed, dst, parentMap),
                  });
                }
              }
            }
            activePairs = nextPairs;
          }
        },
        { readOnly: true }
      );
    } catch (err) {
      throw asPostgresBackendError(err);
    }

    for (const rawSeed of seedIds) {
      const clean = stripNullBytes(rawSeed);
      const found = [...(witnessesBySeed.get(clean) ?? [])].sort(
        (a, b) => b.hops - a.hops || comparePgCCollation(a.sink, b.sink)
      );
      out.set(rawSeed, found);
    }
    return out;
  }

  async gqlFlowWitnesses(
    seedId: string,
    sinkIds: string[]
  ): Promise<Array<{ sink: string; hops: number; pathIds: string[] }>> {
    const cleanSeed = stripNullBytes(seedId);
    const multi = await this.gqlFlowWitnessesMulti([cleanSeed], sinkIds);
    return multi.get(cleanSeed) ?? [];
  }
}

export function openPostgresGraphStore(opts: SpannerStoreOptions): PostgresGraphStore {
  return PostgresGraphStore.open(opts);
}

export function createPostgresGraphStore(opts: SpannerStoreOptions): Promise<PostgresGraphStore> {
  return PostgresGraphStore.create(opts);
}

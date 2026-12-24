/**
 * PostgreSQL Shared Catalog & Cross-Repo Symbol Data-Plane Store
 * (`src/backends/postgres/postgres-registry-store.ts`).
 *
 * Implements 100% of `RegistryStore`'s public surface (`PublicSurface<RegistryStore>`)
 * against vanilla PostgreSQL 18-19+ (including AWS RDS / Aurora and transaction-mode
 * PgBouncer / AWS RDS Proxy):
 *   - Dedicated catalog schema (`"codegraph_registry"` by default, or
 *     `"codegraph_registry_<slug>"` via `toPgRegistrySchema`) sharing one
 *     process-wide `pg.Pool` (`REQ-PAR-01`).
 *   - Zero session-pinned `search_path` or session advisory locks (`REQ-AWS-02`).
 *   - Transaction-scoped `pg_advisory_xact_lock` serializing concurrent DDL
 *     bootstraps on first run.
 *   - Receipt-last `pushFileBundles` with `PENDING_RECEIPT_FINGERPRINT` two-phase
 *     sentinel safety on oversized files, deterministic `COLLATE "C"` primary-key
 *     sorting, intra-batch PK deduplication, strict non-truncating PK validation,
 *     dual row + UTF-8 byte-budget `UNNEST` chunking (`<= 32 MiB`),
 *     `ON CONFLICT DO UPDATE` idempotency, exact `beforeRequest` error-identity
 *     propagation, and bounded jittered retry on `40P01`/`40001`
 *     (`REQ-PAR-05`, `REQ-PAR-06`).
 *   - Exposes `readonly postgresJobLedger: PostgresJobLedger` for native
 *     `SELECT ... FOR NO KEY UPDATE` single-writer fencing (`ARCHITECTURE.md` §1.4).
 */

import { SpannerConfigError, toConnectionProfile } from '../../db/connection-profile';
import type { SpannerRwTransaction } from '../../db/spanner-store';
import { SpannerBackendError } from '../../errors';
import {
  PENDING_RECEIPT_FINGERPRINT,
  REGISTRY_DEFAULT_DATABASE,
  resolveRegistryMaxGroupMods,
  type RegistryConfig,
  type RegistryFileBundle,
  type RegistryJobEventRow,
  type RegistryJobRow,
  type RegistryRepoRow,
  type RegistryStore,
  type SymbolLookup,
} from '../../registry/registry-store';
import {
  clampIndexedString,
  quotePgSchema,
  redactPostgresUrl,
  renderPostgresRegistryDdl,
  stripNullBytes,
  stripNullBytesNullable,
  toPgRegistrySchema,
} from './pg-ident';
import {
  getSharedPostgresPool,
  withPgTransaction,
  type PgTransactionClient,
  type Pool,
  type QueryResultRow,
} from './pg-pool';
import {
  asPostgresBackendError,
  chunkRowsByByteBudget,
  comparePgCCollation,
  extractPgSqlState,
  isPgUndefinedTableError,
  resolvePgUnnestByteBudget,
  withPgTransientRetry,
} from './postgres-graph-store';
import { PostgresJobLedger, validatePgRegistryKey } from './postgres-job-ledger';
import type { PublicSurface } from './type-conformance';

/** Advisory xact lock namespace ID for registry DDL bootstrap (`0x73706372` = "spcr"). */
const PG_REGISTRY_DDL_LOCK_NAMESPACE = 1936748402;

const KEY_READ_PATH_CHUNK = 1_000;
export const UNNEST_SUBCHUNK_ROWS = 10_000;
const PURGE_DATA_CHUNK = 20_000;
const PURGE_JOBS_CHUNK = 100;

const MODS_PER_DEF_UPSERT = 11;
const MODS_PER_REF_UPSERT = 14;
const MODS_PER_DEF_DELETE = 2;
const MODS_PER_REF_DELETE = 2;
const MODS_PER_RECEIPT = 3;

/**
 * Private envelope preserving exact reference identity & class of any error
 * thrown by caller-supplied `beforeRequest` fence/heartbeat hooks across
 * `commitGroupChunk` -> `executeMutationWave`.
 */
class BeforeRequestAbort {
  constructor(readonly rawError: unknown) {}
}

interface PgDefKeyEntry {
  filePath: string;
  symbolHash: Buffer;
}

interface PgRefKeyEntry {
  filePath: string;
  symbolHash: Buffer;
  edgeKind: string;
}

interface PgDefWriteRow {
  filePath: string;
  symbolHash: Buffer;
  symbolNorm: string;
  symbolFull: string;
  nodeId: string;
  kind: string | null;
}

interface PgRefWriteRow {
  filePath: string;
  symbolHash: Buffer;
  edgeKind: string;
  symbolNorm: string;
  versionRef: string | null;
  nodeId: string;
  occCount: number;
  firstLine: number | null;
}

interface PgReceiptWriteRow {
  filePath: string;
  fingerprint: string;
}

interface PgRegistryMutationGroup {
  delDefs: PgDefKeyEntry[];
  delRefs: PgRefKeyEntry[];
  delReceiptPaths: string[];
  upsertDefs: PgDefWriteRow[];
  upsertRefs: PgRefWriteRow[];
  upsertReceipts: PgReceiptWriteRow[];
  estBytes: number;
}

function emptyGroup(): PgRegistryMutationGroup {
  return {
    delDefs: [],
    delRefs: [],
    delReceiptPaths: [],
    upsertDefs: [],
    upsertRefs: [],
    upsertReceipts: [],
    estBytes: 64,
  };
}

function byteLenNullable(s: string | null | undefined): number {
  return s ? Buffer.byteLength(s, 'utf8') : 0;
}

function estimateDefWriteBytes(r: PgDefWriteRow): number {
  return (
    64 +
    Buffer.byteLength(r.filePath, 'utf8') +
    r.symbolHash.length +
    Buffer.byteLength(r.symbolNorm, 'utf8') +
    Buffer.byteLength(r.symbolFull, 'utf8') +
    Buffer.byteLength(r.nodeId, 'utf8') +
    byteLenNullable(r.kind)
  );
}

function estimateRefWriteBytes(r: PgRefWriteRow): number {
  return (
    80 +
    Buffer.byteLength(r.filePath, 'utf8') +
    r.symbolHash.length +
    Buffer.byteLength(r.edgeKind, 'utf8') +
    Buffer.byteLength(r.symbolNorm, 'utf8') +
    byteLenNullable(r.versionRef) +
    Buffer.byteLength(r.nodeId, 'utf8')
  );
}

function toBufferBytea(val: Buffer | Uint8Array | string): Buffer {
  if (Buffer.isBuffer(val)) return val;
  if (val instanceof Uint8Array) return Buffer.from(val.buffer, val.byteOffset, val.byteLength);
  if (val.startsWith('\\x')) return Buffer.from(val.slice(2), 'hex');
  return Buffer.from(val, 'base64');
}

function compareDefKeys(a: PgDefKeyEntry, b: PgDefKeyEntry): number {
  return (
    comparePgCCollation(a.filePath, b.filePath) ||
    Buffer.compare(a.symbolHash, b.symbolHash)
  );
}

function compareRefKeys(a: PgRefKeyEntry, b: PgRefKeyEntry): number {
  return (
    comparePgCCollation(a.filePath, b.filePath) ||
    Buffer.compare(a.symbolHash, b.symbolHash) ||
    comparePgCCollation(a.edgeKind, b.edgeKind)
  );
}

export class PostgresRegistryStore implements PublicSurface<RegistryStore> {
  readonly postgresJobLedger: PostgresJobLedger;
  private closed = false;

  constructor(
    private readonly pool: Pool,
    readonly schemaName: string,
    private readonly quotedSchema: string
  ) {
    this.postgresJobLedger = new PostgresJobLedger(pool, schemaName, quotedSchema);
  }

  static open(cfg: RegistryConfig): PostgresRegistryStore {
    const profile = toConnectionProfile(cfg);
    if (profile.backend !== 'postgres') {
      throw new SpannerConfigError(
        `PostgresRegistryStore requires backend: "postgres" (received "${profile.backend}").`
      );
    }
    let schemaName: string;
    let quotedSchema: string;
    try {
      schemaName = toPgRegistrySchema(cfg.database ?? REGISTRY_DEFAULT_DATABASE);
      quotedSchema = quotePgSchema(schemaName);
    } catch (err) {
      throw new SpannerConfigError(err instanceof Error ? err.message : String(err));
    }
    const pool = getSharedPostgresPool(profile.postgresUrl);
    return new PostgresRegistryStore(pool, schemaName, quotedSchema);
  }

  static async create(cfg: RegistryConfig): Promise<PostgresRegistryStore> {
    const store = PostgresRegistryStore.open(cfg);
    await store.bootstrapSchema();
    return store;
  }

  static async openOrCreate(cfg: RegistryConfig): Promise<PostgresRegistryStore> {
    const store = PostgresRegistryStore.open(cfg);
    const quotedSchema = store.quotedSchema;
    try {
      await store.pool.query(`SELECT 1 AS one FROM ${quotedSchema}.repos LIMIT 1`);
      return store;
    } catch (err) {
      const sqlState = extractPgSqlState(err);
      if (!isPgUndefinedTableError(err) && sqlState !== '3F000') {
        await store.close().catch(() => undefined);
        throw asPostgresBackendError(err);
      }
      await store.bootstrapSchema();
      return store;
    }
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new SpannerBackendError(`PostgresRegistryStore (${this.schemaName}) is closed.`);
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

  private async bootstrapSchema(): Promise<void> {
    this.assertOpen();
    const quotedSchema = this.quotedSchema;
    const statements = renderPostgresRegistryDdl(this.schemaName);
    try {
      await withPgTransaction(this.pool, async (tx) => {
        await tx.query('SELECT pg_advisory_xact_lock($1::int, hashtext($2::text))', [
          PG_REGISTRY_DDL_LOCK_NAMESPACE,
          this.schemaName,
        ]);
        await tx.query(`CREATE SCHEMA IF NOT EXISTS ${quotedSchema}`);
        for (const stmt of statements) {
          await tx.query(stmt);
        }
      });
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async runTransaction<T>(_fn: (txn: SpannerRwTransaction) => Promise<T>): Promise<T> {
    this.assertOpen();
    throw new SpannerBackendError(
      'PostgresRegistryStore does not execute GoogleSQL SpannerRwTransaction callbacks; use postgresJobLedger or native store methods.'
    );
  }

  async dropDatabase(): Promise<void> {
    this.assertOpen();
    try {
      await this.pool.query(`DROP SCHEMA IF EXISTS ${this.quotedSchema} CASCADE`);
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async close(): Promise<void> {
    this.closed = true;
  }

  async ensureRepo(
    repoId: string,
    info: { graphDatabase: string; gitRemote?: string; defaultBranch?: string }
  ): Promise<void> {
    this.assertOpen();
    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const cleanGraphDb = stripNullBytes(info.graphDatabase);
    const rawRemote = stripNullBytesNullable(info.gitRemote);
    const cleanRemote = rawRemote == null ? null : redactPostgresUrl(rawRemote);
    const cleanBranch = stripNullBytesNullable(info.defaultBranch);

    try {
      await withPgTransientRetry(async () => {
        // Exact upstream parity (`src/registry/registry-store.ts:311-315`):
        // on ALREADY_EXISTS update ONLY `graph_database` and `updated_at`,
        // never mutating `git_remote`, `default_branch`, or coordination fields.
        await this.pool.query(
          `INSERT INTO ${this.quotedSchema}.repos (
             repo_id, graph_database, git_remote, default_branch, writer_epoch, updated_at
           )
           VALUES ($1, $2, $3, $4, 0, clock_timestamp())
           ON CONFLICT (repo_id) DO UPDATE SET
             graph_database = EXCLUDED.graph_database,
             updated_at = clock_timestamp()`,
          [cleanRepoId, cleanGraphDb, cleanRemote, cleanBranch]
        );
      });
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async getRepoHeadSha(repoId: string): Promise<string | null> {
    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const rows = await this.q<{ head_sha: string | null }>(
      `SELECT head_sha FROM ${this.quotedSchema}.repos WHERE repo_id = $1`,
      [cleanRepoId]
    );
    return rows[0]?.head_sha ?? null;
  }

  async listRepos(): Promise<RegistryRepoRow[]> {
    // Table-qualify `ORDER BY r.updated_at DESC` so PostgreSQL resolves the
    // indexed `TIMESTAMPTZ` table column (`idx_repos_updated_at`) rather than
    // the `to_char(...) AS updated_at` output alias.
    const rows = await this.q<RegistryRepoRow & QueryResultRow>(
      `SELECT r.repo_id,
              r.git_remote,
              r.default_branch,
              r.graph_database,
              r.languages,
              r.head_sha,
              r.extractor_version,
              r.artifact_policy,
              r.writer_epoch,
              r.active_job_id,
              to_char(r.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at
       FROM ${this.quotedSchema}.repos r
       ORDER BY r.updated_at DESC, r.repo_id ASC`
    );
    return rows.map((r) => ({
      repo_id: r.repo_id,
      git_remote: r.git_remote == null ? null : redactPostgresUrl(r.git_remote),
      default_branch: r.default_branch ?? null,
      graph_database: r.graph_database,
      languages: Array.isArray(r.languages) ? r.languages : null,
      head_sha: r.head_sha ?? null,
      extractor_version: r.extractor_version ?? null,
      artifact_policy: r.artifact_policy,
      writer_epoch: Number(r.writer_epoch),
      active_job_id: r.active_job_id ?? null,
      updated_at: String(r.updated_at),
    }));
  }

  async listRecentJobs(repoId: string, limit = 20): Promise<RegistryJobRow[]> {
    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const safeLimit = Math.max(0, Math.trunc(limit));
    // Table-qualify `ORDER BY j.created_at DESC` so PostgreSQL uses
    // `idx_index_jobs_repo_created (repo_id, created_at DESC)` rather than
    // sorting on the `to_char(...) AS created_at` text alias.
    const rows = await this.q<RegistryJobRow & QueryResultRow>(
      `SELECT j.job_id,
              j.epoch,
              j.kind,
              j.target_sha,
              j.corpus_hash,
              j.state,
              j.stage_detail,
              j.artifact_uri,
              j.error_stage,
              j.error_message,
              j.worker,
              CASE
                WHEN j.heartbeat_at IS NULL THEN NULL
                ELSE to_char(j.heartbeat_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
              END AS heartbeat_at,
              to_char(j.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at,
              CASE
                WHEN j.finished_at IS NULL THEN NULL
                ELSE to_char(j.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
              END AS finished_at
       FROM ${this.quotedSchema}.index_jobs j
       WHERE j.repo_id = $1
       ORDER BY j.created_at DESC, j.epoch DESC, j.job_id ASC
       LIMIT $2::int`,
      [cleanRepoId, safeLimit]
    );
    return rows.map((r) => ({
      job_id: r.job_id,
      epoch: Number(r.epoch),
      kind: r.kind,
      target_sha: r.target_sha,
      corpus_hash: r.corpus_hash ?? null,
      state: r.state,
      stage_detail: r.stage_detail == null ? null : redactPostgresUrl(r.stage_detail),
      artifact_uri: r.artifact_uri == null ? null : redactPostgresUrl(r.artifact_uri),
      error_stage: r.error_stage ?? null,
      error_message: r.error_message == null ? null : redactPostgresUrl(r.error_message),
      worker: r.worker ?? null,
      heartbeat_at: r.heartbeat_at == null ? null : String(r.heartbeat_at),
      created_at: String(r.created_at),
      finished_at: r.finished_at == null ? null : String(r.finished_at),
    }));
  }

  async getJobEvents(repoId: string, jobId: string): Promise<RegistryJobEventRow[]> {
    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(jobId, 'job_id', 400);
    const rows = await this.q<RegistryJobEventRow & QueryResultRow>(
      `SELECT seq,
              to_char(at_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS at_time,
              from_state,
              to_state,
              detail
       FROM ${this.quotedSchema}.job_events
       WHERE repo_id = $1 AND job_id = $2
       ORDER BY seq ASC`,
      [cleanRepoId, cleanJobId]
    );
    return rows.map((r) => ({
      seq: Number(r.seq),
      at_time: String(r.at_time),
      from_state: r.from_state ?? null,
      to_state: r.to_state,
      detail: r.detail == null ? null : redactPostgresUrl(r.detail),
    }));
  }

  async getRegistryFiles(repoId: string): Promise<Map<string, string>> {
    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const rows = await this.q<{ file_path: string; fingerprint: string }>(
      `SELECT file_path, fingerprint
       FROM ${this.quotedSchema}.registry_files
       WHERE repo_id = $1
       ORDER BY file_path ASC`,
      [cleanRepoId]
    );
    return new Map(rows.map((r) => [r.file_path, r.fingerprint]));
  }

  async getExistingSymbolKeys(
    repoId: string,
    paths: string[]
  ): Promise<{
    defKeys: Map<string, Buffer[]>;
    refKeys: Map<string, Array<{ hash: Buffer; edgeKind: string }>>;
  }> {
    this.assertOpen();
    const defKeys = new Map<string, Buffer[]>();
    const refKeys = new Map<string, Array<{ hash: Buffer; edgeKind: string }>>();
    if (paths.length === 0) return { defKeys, refKeys };

    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const cleanPaths = [
      ...new Set(paths.map((p) => validatePgRegistryKey(p, 'file_path', 2000))),
    ];

    for (let i = 0; i < cleanPaths.length; i += KEY_READ_PATH_CHUNK) {
      const batch = cleanPaths.slice(i, i + KEY_READ_PATH_CHUNK);
      const defs = await this.q<{ file_path: string; symbol_hash: Buffer | string }>(
        `SELECT file_path, symbol_hash
         FROM ${this.quotedSchema}.symbol_defs
         WHERE repo_id = $1 AND file_path = ANY($2::text[])`,
        [cleanRepoId, batch]
      );
      for (const d of defs) {
        let list = defKeys.get(d.file_path);
        if (!list) {
          list = [];
          defKeys.set(d.file_path, list);
        }
        list.push(toBufferBytea(d.symbol_hash));
      }

      const refs = await this.q<{
        file_path: string;
        symbol_hash: Buffer | string;
        edge_kind: string;
      }>(
        `SELECT file_path, symbol_hash, edge_kind
         FROM ${this.quotedSchema}.symbol_refs
         WHERE repo_id = $1 AND file_path = ANY($2::text[])`,
        [cleanRepoId, batch]
      );
      for (const r of refs) {
        let list = refKeys.get(r.file_path);
        if (!list) {
          list = [];
          refKeys.set(r.file_path, list);
        }
        list.push({
          hash: toBufferBytea(r.symbol_hash),
          edgeKind: r.edge_kind,
        });
      }
    }

    return { defKeys, refKeys };
  }

  async pushFileBundles(
    repoId: string,
    bundles: RegistryFileBundle[],
    removed: string[],
    existing: Awaited<ReturnType<RegistryStore['getExistingSymbolKeys']>>,
    beforeRequest?: () => Promise<void>
  ): Promise<void> {
    this.assertOpen();
    if (bundles.length === 0 && removed.length === 0) return;

    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const maxGroupMods = resolveRegistryMaxGroupMods();
    const maxDefDeletes = Math.max(1, Math.floor(maxGroupMods / MODS_PER_DEF_DELETE));
    const maxRefDeletes = Math.max(1, Math.floor(maxGroupMods / MODS_PER_REF_DELETE));
    const maxDefUpserts = Math.max(1, Math.floor(maxGroupMods / MODS_PER_DEF_UPSERT));
    const maxRefUpserts = Math.max(1, Math.floor(maxGroupMods / MODS_PER_REF_UPSERT));

    const pendingReceiptGroups: PgRegistryMutationGroup[] = [];
    const preReceiptDataGroups: PgRegistryMutationGroup[] = [];
    const mainGroups: PgRegistryMutationGroup[] = [];

    const pushChunked = <T>(
      items: readonly T[],
      chunkSize: number,
      build: (g: PgRegistryMutationGroup, slice: T[]) => void
    ): void => {
      for (let i = 0; i < items.length; i += chunkSize) {
        const g = emptyGroup();
        build(g, items.slice(i, i + chunkSize));
        preReceiptDataGroups.push(g);
      }
    };

    // Deduplicate intra-batch file bundles by `cleanPath` (last bundle wins) and
    // deduplicate intra-bundle `defs`/`refs` by PK (last entry wins) before group
    // splitting so multi-chunk concurrent waves stay 100% deterministic.
    const dedupedBundlesByPath = new Map<
      string,
      { cleanPath: string; cleanFp: string; bundle: RegistryFileBundle }
    >();
    for (const b of bundles) {
      const cleanPath = validatePgRegistryKey(b.path, 'file_path', 2000);
      dedupedBundlesByPath.set(cleanPath, {
        cleanPath,
        cleanFp: stripNullBytes(b.fingerprint),
        bundle: b,
      });
    }

    for (const { cleanPath, cleanFp, bundle: b } of dedupedBundlesByPath.values()) {
      const defRowMap = new Map<string, PgDefWriteRow>();
      for (const d of b.defs) {
        const symbolHash = toBufferBytea(d.symbolHash);
        defRowMap.set(symbolHash.toString('hex'), {
          filePath: cleanPath,
          symbolHash,
          symbolNorm: clampIndexedString(d.symbolNorm, 2000),
          symbolFull: stripNullBytes(d.symbolFull),
          nodeId: clampIndexedString(d.nodeId, 200),
          kind: d.kind == null ? null : clampIndexedString(d.kind, 128),
        });
      }
      const defRows: PgDefWriteRow[] = [...defRowMap.values()];

      const refRowMap = new Map<string, PgRefWriteRow>();
      for (const r of b.refs) {
        const symbolHash = toBufferBytea(r.symbolHash);
        const edgeKind = validatePgRegistryKey(r.edgeKind, 'edge_kind', 128);
        refRowMap.set(`${symbolHash.toString('hex')}|${edgeKind}`, {
          filePath: cleanPath,
          symbolHash,
          edgeKind,
          symbolNorm: clampIndexedString(r.symbolNorm, 2000),
          versionRef: null,
          nodeId: clampIndexedString(r.nodeId, 200),
          occCount: Math.trunc(Number(r.occCount)),
          firstLine: r.firstLine == null ? null : Math.trunc(Number(r.firstLine)),
        });
      }
      const refRows: PgRefWriteRow[] = [...refRowMap.values()];

      const newDefHex = new Set(defRowMap.keys());
      const existingDefsForPath =
        existing.defKeys.get(b.path) ?? existing.defKeys.get(cleanPath) ?? [];
      const staleDefs: PgDefKeyEntry[] = existingDefsForPath
        .filter((h) => !newDefHex.has(h.toString('hex')))
        .map((h) => ({ filePath: cleanPath, symbolHash: toBufferBytea(h) }));

      const newRefKeys = new Set(refRowMap.keys());
      const existingRefsForPath =
        existing.refKeys.get(b.path) ?? existing.refKeys.get(cleanPath) ?? [];
      const staleRefs: PgRefKeyEntry[] = existingRefsForPath
        .filter(
          (r) =>
            !newRefKeys.has(
              `${r.hash.toString('hex')}|${validatePgRegistryKey(r.edgeKind, 'edge_kind', 128)}`
            )
        )
        .map((r) => ({
          filePath: cleanPath,
          symbolHash: toBufferBytea(r.hash),
          edgeKind: validatePgRegistryKey(r.edgeKind, 'edge_kind', 128),
        }));

      const estMods =
        staleDefs.length * MODS_PER_DEF_DELETE +
        staleRefs.length * MODS_PER_REF_DELETE +
        defRows.length * MODS_PER_DEF_UPSERT +
        refRows.length * MODS_PER_REF_UPSERT +
        MODS_PER_RECEIPT;

      if (estMods <= maxGroupMods) {
        const g = emptyGroup();
        g.delDefs.push(...staleDefs);
        g.delRefs.push(...staleRefs);
        g.upsertDefs.push(...defRows);
        g.upsertRefs.push(...refRows);
        g.upsertReceipts.push({ filePath: cleanPath, fingerprint: cleanFp });
        g.estBytes +=
          staleDefs.length * 96 +
          staleRefs.length * 128 +
          defRows.reduce((s, r) => s + estimateDefWriteBytes(r), 0) +
          refRows.reduce((s, r) => s + estimateRefWriteBytes(r), 0) +
          Buffer.byteLength(cleanPath, 'utf8') +
          Buffer.byteLength(cleanFp, 'utf8') +
          64;
        mainGroups.push(g);
      } else {
        // Two-phase sentinel receipt (`__pending__`) before flushing split data chunks.
        const sentinelGroup = emptyGroup();
        sentinelGroup.upsertReceipts.push({
          filePath: cleanPath,
          fingerprint: PENDING_RECEIPT_FINGERPRINT,
        });
        sentinelGroup.estBytes += Buffer.byteLength(cleanPath, 'utf8') + 64;
        pendingReceiptGroups.push(sentinelGroup);

        pushChunked(staleDefs, maxDefDeletes, (g, slice) => {
          g.delDefs.push(...slice);
          g.estBytes += slice.length * 96;
        });
        pushChunked(staleRefs, maxRefDeletes, (g, slice) => {
          g.delRefs.push(...slice);
          g.estBytes += slice.length * 128;
        });
        pushChunked(defRows, maxDefUpserts, (g, slice) => {
          g.upsertDefs.push(...slice);
          g.estBytes += slice.reduce((s, r) => s + estimateDefWriteBytes(r), 0);
        });
        pushChunked(refRows, maxRefUpserts, (g, slice) => {
          g.upsertRefs.push(...slice);
          g.estBytes += slice.reduce((s, r) => s + estimateRefWriteBytes(r), 0);
        });

        const finalReceiptGroup = emptyGroup();
        finalReceiptGroup.upsertReceipts.push({ filePath: cleanPath, fingerprint: cleanFp });
        finalReceiptGroup.estBytes +=
          Buffer.byteLength(cleanPath, 'utf8') + Buffer.byteLength(cleanFp, 'utf8') + 64;
        mainGroups.push(finalReceiptGroup);
      }
    }

    const dedupedRemovedByPath = new Map<string, string>();
    for (const rawPath of removed) {
      const cleanPath = validatePgRegistryKey(rawPath, 'file_path', 2000);
      if (dedupedBundlesByPath.has(cleanPath)) continue;
      dedupedRemovedByPath.set(cleanPath, rawPath);
    }

    for (const [cleanPath, rawPath] of dedupedRemovedByPath.entries()) {
      const oldDefs = (
        existing.defKeys.get(rawPath) ?? existing.defKeys.get(cleanPath) ?? []
      ).map((h) => ({ filePath: cleanPath, symbolHash: toBufferBytea(h) }));
      const oldRefs = (
        existing.refKeys.get(rawPath) ?? existing.refKeys.get(cleanPath) ?? []
      ).map((r) => ({
        filePath: cleanPath,
        symbolHash: toBufferBytea(r.hash),
        edgeKind: validatePgRegistryKey(r.edgeKind, 'edge_kind', 128),
      }));

      const estMods =
        oldDefs.length * MODS_PER_DEF_DELETE +
        oldRefs.length * MODS_PER_REF_DELETE +
        MODS_PER_RECEIPT;

      if (estMods <= maxGroupMods) {
        const g = emptyGroup();
        g.delDefs.push(...oldDefs);
        g.delRefs.push(...oldRefs);
        g.delReceiptPaths.push(cleanPath);
        g.estBytes +=
          oldDefs.length * 96 +
          oldRefs.length * 128 +
          Buffer.byteLength(cleanPath, 'utf8') +
          64;
        mainGroups.push(g);
      } else {
        pushChunked(oldDefs, maxDefDeletes, (g, slice) => {
          g.delDefs.push(...slice);
          g.estBytes += slice.length * 96;
        });
        pushChunked(oldRefs, maxRefDeletes, (g, slice) => {
          g.delRefs.push(...slice);
          g.estBytes += slice.length * 128;
        });
        const delReceiptGroup = emptyGroup();
        delReceiptGroup.delReceiptPaths.push(cleanPath);
        delReceiptGroup.estBytes += Buffer.byteLength(cleanPath, 'utf8') + 64;
        mainGroups.push(delReceiptGroup);
      }
    }

    const requestCounter = { sent: 0 };
    if (pendingReceiptGroups.length > 0) {
      await this.executeMutationWave(cleanRepoId, pendingReceiptGroups, beforeRequest, requestCounter);
    }
    if (preReceiptDataGroups.length > 0) {
      await this.executeMutationWave(cleanRepoId, preReceiptDataGroups, beforeRequest, requestCounter);
    }
    if (mainGroups.length > 0) {
      await this.executeMutationWave(cleanRepoId, mainGroups, beforeRequest, requestCounter);
    }
  }

  private async executeMutationWave(
    cleanRepoId: string,
    groups: readonly PgRegistryMutationGroup[],
    beforeRequest: (() => Promise<void>) | undefined,
    requestCounter: { sent: number }
  ): Promise<void> {
    if (groups.length === 0) return;

    const perRequest = Math.max(
      1,
      Math.trunc(Number(process.env.SPANNERCG_REGISTRY_GROUPS ?? 500) || 500)
    );
    const byteBudget = resolvePgUnnestByteBudget();
    const chunks = chunkRowsByByteBudget(groups, perRequest, byteBudget, (g) => g.estBytes);

    const rawFailAfter = process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;
    const failAfter =
      rawFailAfter !== undefined && rawFailAfter.trim() !== '' ? Number(rawFailAfter) : null;
    const sequentialSeam =
      (failAfter !== null && Number.isFinite(failAfter)) ||
      /^registry-request(?::|$)/.test(process.env.SPANNERCG_TEST_CRASH_AT ?? '') ||
      process.env.SPANNERCG_TEST_HOLD_AT === 'registry-request';
    const concurrency = sequentialSeam
      ? 1
      : Math.max(
          1,
          Math.trunc(Number(process.env.SPANNERCG_REGISTRY_CONCURRENCY ?? 6) || 6)
        );

    let nextIdx = 0;
    const worker = async (): Promise<void> => {
      for (;;) {
        const idx = nextIdx++;
        if (idx >= chunks.length) return;

        if (failAfter !== null && Number.isFinite(failAfter) && requestCounter.sent >= failAfter) {
          throw new Error(
            `SPANNERCG_TEST_REGISTRY_FAIL_AFTER tripped after ${requestCounter.sent} requests`
          );
        }

        const chunk = chunks[idx]!;
        await this.commitGroupChunk(cleanRepoId, chunk, byteBudget, beforeRequest);
        requestCounter.sent++;
      }
    };

    try {
      await Promise.all(
        Array.from({ length: Math.min(concurrency, chunks.length) }, () => worker())
      );
    } catch (err) {
      if (err instanceof BeforeRequestAbort) {
        throw err.rawError;
      }
      if (
        err instanceof Error &&
        err.message.startsWith('SPANNERCG_TEST_REGISTRY_FAIL_AFTER tripped')
      ) {
        throw err;
      }
      throw asPostgresBackendError(err);
    }
  }

  private async commitGroupChunk(
    cleanRepoId: string,
    chunk: readonly PgRegistryMutationGroup[],
    byteBudget: number,
    beforeRequest?: () => Promise<void>
  ): Promise<void> {
    const delDefMap = new Map<string, PgDefKeyEntry>();
    const delRefMap = new Map<string, PgRefKeyEntry>();
    const delReceiptSet = new Set<string>();
    const upsertDefMap = new Map<string, PgDefWriteRow>();
    const upsertRefMap = new Map<string, PgRefWriteRow>();
    const upsertReceiptMap = new Map<string, PgReceiptWriteRow>();

    for (const g of chunk) {
      for (const d of g.delDefs) {
        delDefMap.set(`${d.filePath}\0${d.symbolHash.toString('hex')}`, d);
      }
      for (const r of g.delRefs) {
        delRefMap.set(`${r.filePath}\0${r.symbolHash.toString('hex')}\0${r.edgeKind}`, r);
      }
      for (const p of g.delReceiptPaths) {
        delReceiptSet.add(p);
      }
      for (const d of g.upsertDefs) {
        const k = `${d.filePath}\0${d.symbolHash.toString('hex')}`;
        delDefMap.delete(k);
        upsertDefMap.set(k, d);
      }
      for (const r of g.upsertRefs) {
        const k = `${r.filePath}\0${r.symbolHash.toString('hex')}\0${r.edgeKind}`;
        delRefMap.delete(k);
        upsertRefMap.set(k, r);
      }
      for (const rec of g.upsertReceipts) {
        delReceiptSet.delete(rec.filePath);
        upsertReceiptMap.set(rec.filePath, rec);
      }
    }

    const delDefs = [...delDefMap.values()].sort(compareDefKeys);
    const delRefs = [...delRefMap.values()].sort(compareRefKeys);
    const delReceipts = [...delReceiptSet].sort(comparePgCCollation);
    const upsertDefs = [...upsertDefMap.values()].sort(compareDefKeys);
    const upsertRefs = [...upsertRefMap.values()].sort(compareRefKeys);
    const upsertReceipts = [...upsertReceiptMap.values()].sort((a, b) =>
      comparePgCCollation(a.filePath, b.filePath)
    );

    try {
      await withPgTransientRetry(async () => {
        if (beforeRequest) {
          try {
            await beforeRequest();
          } catch (cbErr) {
            throw new BeforeRequestAbort(cbErr);
          }
        }

        await withPgTransaction(this.pool, async (tx) => {
          await this.applyChunkStatements(
            tx,
            cleanRepoId,
            byteBudget,
            delDefs,
            delRefs,
            delReceipts,
            upsertDefs,
            upsertRefs,
            upsertReceipts
          );
        });
      });
    } catch (err) {
      if (err instanceof BeforeRequestAbort) throw err;
      throw asPostgresBackendError(err);
    }
  }

  private async applyChunkStatements(
    tx: PgTransactionClient,
    cleanRepoId: string,
    byteBudget: number,
    delDefs: readonly PgDefKeyEntry[],
    delRefs: readonly PgRefKeyEntry[],
    delReceipts: readonly string[],
    upsertDefs: readonly PgDefWriteRow[],
    upsertRefs: readonly PgRefWriteRow[],
    upsertReceipts: readonly PgReceiptWriteRow[]
  ): Promise<void> {
    // 1. Removed file paths: sweep all symbol_defs, symbol_refs, and registry_files for removed paths.
    if (delReceipts.length > 0) {
      for (let i = 0; i < delReceipts.length; i += UNNEST_SUBCHUNK_ROWS) {
        const pathsSlice = delReceipts.slice(i, i + UNNEST_SUBCHUNK_ROWS);
        await tx.query(
          `DELETE FROM ${this.quotedSchema}.symbol_defs
           WHERE repo_id = $1 AND file_path = ANY($2::text[])`,
          [cleanRepoId, pathsSlice]
        );
        await tx.query(
          `DELETE FROM ${this.quotedSchema}.symbol_refs
           WHERE repo_id = $1 AND file_path = ANY($2::text[])`,
          [cleanRepoId, pathsSlice]
        );
        await tx.query(
          `DELETE FROM ${this.quotedSchema}.registry_files
           WHERE repo_id = $1 AND file_path = ANY($2::text[])`,
          [cleanRepoId, pathsSlice]
        );
      }
    }

    // 2. Keyed stale symbol_defs deletes.
    if (delDefs.length > 0) {
      for (let i = 0; i < delDefs.length; i += UNNEST_SUBCHUNK_ROWS) {
        const slice = delDefs.slice(i, i + UNNEST_SUBCHUNK_ROWS);
        await tx.query(
          `DELETE FROM ${this.quotedSchema}.symbol_defs d
           USING unnest($2::text[], $3::bytea[]) AS u(file_path, symbol_hash)
           WHERE d.repo_id = $1
             AND d.file_path = u.file_path
             AND d.symbol_hash = u.symbol_hash`,
          [cleanRepoId, slice.map((x) => x.filePath), slice.map((x) => x.symbolHash)]
        );
      }
    }

    // 3. Keyed stale symbol_refs deletes.
    if (delRefs.length > 0) {
      for (let i = 0; i < delRefs.length; i += UNNEST_SUBCHUNK_ROWS) {
        const slice = delRefs.slice(i, i + UNNEST_SUBCHUNK_ROWS);
        await tx.query(
          `DELETE FROM ${this.quotedSchema}.symbol_refs r
           USING unnest($2::text[], $3::bytea[], $4::text[]) AS u(file_path, symbol_hash, edge_kind)
           WHERE r.repo_id = $1
             AND r.file_path = u.file_path
             AND r.symbol_hash = u.symbol_hash
             AND r.edge_kind = u.edge_kind`,
          [
            cleanRepoId,
            slice.map((x) => x.filePath),
            slice.map((x) => x.symbolHash),
            slice.map((x) => x.edgeKind),
          ]
        );
      }
    }

    // 4. Columnar UNNEST symbol_defs upserts.
    if (upsertDefs.length > 0) {
      const defSlices = chunkRowsByByteBudget(
        upsertDefs,
        UNNEST_SUBCHUNK_ROWS,
        byteBudget,
        estimateDefWriteBytes
      );
      for (const slice of defSlices) {
        await tx.query(
          `INSERT INTO ${this.quotedSchema}.symbol_defs (
             repo_id, file_path, symbol_hash, symbol_norm, symbol_full, node_id, kind
           )
           SELECT $1::text, u.file_path, u.symbol_hash, u.symbol_norm, u.symbol_full, u.node_id, u.kind
           FROM unnest(
             $2::text[],
             $3::bytea[],
             $4::text[],
             $5::text[],
             $6::text[],
             $7::text[]
           ) AS u(file_path, symbol_hash, symbol_norm, symbol_full, node_id, kind)
           ON CONFLICT (repo_id, file_path, symbol_hash) DO UPDATE SET
             symbol_norm = EXCLUDED.symbol_norm,
             symbol_full = EXCLUDED.symbol_full,
             node_id = EXCLUDED.node_id,
             kind = EXCLUDED.kind`,
          [
            cleanRepoId,
            slice.map((x) => x.filePath),
            slice.map((x) => x.symbolHash),
            slice.map((x) => x.symbolNorm),
            slice.map((x) => x.symbolFull),
            slice.map((x) => x.nodeId),
            slice.map((x) => x.kind),
          ]
        );
      }
    }

    // 5. Columnar UNNEST symbol_refs upserts.
    if (upsertRefs.length > 0) {
      const refSlices = chunkRowsByByteBudget(
        upsertRefs,
        UNNEST_SUBCHUNK_ROWS,
        byteBudget,
        estimateRefWriteBytes
      );
      for (const slice of refSlices) {
        await tx.query(
          `INSERT INTO ${this.quotedSchema}.symbol_refs (
             repo_id, file_path, symbol_hash, edge_kind, symbol_norm,
             version_ref, node_id, occ_count, first_line
           )
           SELECT $1::text, u.file_path, u.symbol_hash, u.edge_kind, u.symbol_norm,
                  u.version_ref, u.node_id, u.occ_count, u.first_line
           FROM unnest(
             $2::text[],
             $3::bytea[],
             $4::text[],
             $5::text[],
             $6::text[],
             $7::text[],
             $8::bigint[],
             $9::bigint[]
           ) AS u(
             file_path, symbol_hash, edge_kind, symbol_norm,
             version_ref, node_id, occ_count, first_line
           )
           ON CONFLICT (repo_id, file_path, symbol_hash, edge_kind) DO UPDATE SET
             symbol_norm = EXCLUDED.symbol_norm,
             version_ref = EXCLUDED.version_ref,
             node_id = EXCLUDED.node_id,
             occ_count = EXCLUDED.occ_count,
             first_line = EXCLUDED.first_line`,
          [
            cleanRepoId,
            slice.map((x) => x.filePath),
            slice.map((x) => x.symbolHash),
            slice.map((x) => x.edgeKind),
            slice.map((x) => x.symbolNorm),
            slice.map((x) => x.versionRef),
            slice.map((x) => x.nodeId),
            slice.map((x) => x.occCount),
            slice.map((x) => x.firstLine),
          ]
        );
      }
    }

    // 6. Receipt-last registry_files upserts.
    if (upsertReceipts.length > 0) {
      for (let i = 0; i < upsertReceipts.length; i += UNNEST_SUBCHUNK_ROWS) {
        const slice = upsertReceipts.slice(i, i + UNNEST_SUBCHUNK_ROWS);
        await tx.query(
          `INSERT INTO ${this.quotedSchema}.registry_files (repo_id, file_path, fingerprint)
           SELECT $1::text, u.file_path, u.fingerprint
           FROM unnest($2::text[], $3::text[]) AS u(file_path, fingerprint)
           ON CONFLICT (repo_id, file_path) DO UPDATE SET
             fingerprint = EXCLUDED.fingerprint`,
          [cleanRepoId, slice.map((x) => x.filePath), slice.map((x) => x.fingerprint)]
        );
      }
    }
  }

  async purgeRepo(
    repoId: string,
    onProgress?: (table: string, deleted: number) => void
  ): Promise<{ refs: number; defs: number; files: number; jobs: number }> {
    this.assertOpen();
    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);

    const drainChunked = async (
      table: string,
      deleteChunkSql: string,
      limit: number
    ): Promise<number> => {
      let total = 0;
      for (;;) {
        const deletedInPage = await withPgTransientRetry(async () => {
          const res = await this.pool.query(deleteChunkSql, [cleanRepoId, limit]);
          return res.rowCount ?? 0;
        });
        if (deletedInPage === 0) return total;
        total += deletedInPage;
        onProgress?.(table, total);
      }
    };

    try {
      const refs = await drainChunked(
        'symbol_refs',
        `WITH batch AS (
           SELECT file_path, symbol_hash, edge_kind
           FROM ${this.quotedSchema}.symbol_refs
           WHERE repo_id = $1
           ORDER BY file_path ASC, symbol_hash ASC, edge_kind ASC
           LIMIT $2::int
         )
         DELETE FROM ${this.quotedSchema}.symbol_refs t
         USING batch b
         WHERE t.repo_id = $1
           AND t.file_path = b.file_path
           AND t.symbol_hash = b.symbol_hash
           AND t.edge_kind = b.edge_kind`,
        PURGE_DATA_CHUNK
      );

      const defs = await drainChunked(
        'symbol_defs',
        `WITH batch AS (
           SELECT file_path, symbol_hash
           FROM ${this.quotedSchema}.symbol_defs
           WHERE repo_id = $1
           ORDER BY file_path ASC, symbol_hash ASC
           LIMIT $2::int
         )
         DELETE FROM ${this.quotedSchema}.symbol_defs t
         USING batch b
         WHERE t.repo_id = $1
           AND t.file_path = b.file_path
           AND t.symbol_hash = b.symbol_hash`,
        PURGE_DATA_CHUNK
      );

      const files = await drainChunked(
        'registry_files',
        `WITH batch AS (
           SELECT file_path
           FROM ${this.quotedSchema}.registry_files
           WHERE repo_id = $1
           ORDER BY file_path ASC
           LIMIT $2::int
         )
         DELETE FROM ${this.quotedSchema}.registry_files t
         USING batch b
         WHERE t.repo_id = $1
           AND t.file_path = b.file_path`,
        PURGE_DATA_CHUNK
      );

      const jobs = await drainChunked(
        'index_jobs',
        `WITH batch AS (
           SELECT job_id
           FROM ${this.quotedSchema}.index_jobs
           WHERE repo_id = $1
           ORDER BY job_id ASC
           LIMIT $2::int
         )
         DELETE FROM ${this.quotedSchema}.index_jobs t
         USING batch b
         WHERE t.repo_id = $1
           AND t.job_id = b.job_id`,
        PURGE_JOBS_CHUNK
      );

      await withPgTransientRetry(async () => {
        await this.pool.query(
          `DELETE FROM ${this.quotedSchema}.repos WHERE repo_id = $1`,
          [cleanRepoId]
        );
      });

      return { refs, defs, files, jobs };
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async getRepo(repoId: string): Promise<RegistryRepoRow | null> {
    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const rows = await this.q<RegistryRepoRow & QueryResultRow>(
      `SELECT r.repo_id,
              r.git_remote,
              r.default_branch,
              r.graph_database,
              r.languages,
              r.head_sha,
              r.extractor_version,
              r.artifact_policy,
              r.writer_epoch,
              r.active_job_id,
              to_char(r.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at
       FROM ${this.quotedSchema}.repos r
       WHERE r.repo_id = $1`,
      [cleanRepoId]
    );
    const r = rows[0];
    if (!r) return null;
    return {
      repo_id: r.repo_id,
      git_remote: r.git_remote == null ? null : redactPostgresUrl(r.git_remote),
      default_branch: r.default_branch ?? null,
      graph_database: r.graph_database,
      languages: Array.isArray(r.languages) ? r.languages : null,
      head_sha: r.head_sha ?? null,
      extractor_version: r.extractor_version ?? null,
      artifact_policy: r.artifact_policy,
      writer_epoch: Number(r.writer_epoch),
      active_job_id: r.active_job_id ?? null,
      updated_at: String(r.updated_at),
    };
  }

  async countRepoData(
    repoId: string
  ): Promise<{ files: number; defs: number; refs: number; jobs: number }> {
    const cleanRepoId = validatePgRegistryKey(repoId, 'repo_id', 400);
    const [row] = await this.q<{
      files: number;
      defs: number;
      refs: number;
      jobs: number;
    }>(
      `SELECT
         (SELECT COUNT(*) FROM ${this.quotedSchema}.registry_files WHERE repo_id = $1) AS files,
         (SELECT COUNT(*) FROM ${this.quotedSchema}.symbol_defs WHERE repo_id = $1) AS defs,
         (SELECT COUNT(*) FROM ${this.quotedSchema}.symbol_refs WHERE repo_id = $1) AS refs,
         (SELECT COUNT(*) FROM ${this.quotedSchema}.index_jobs WHERE repo_id = $1) AS jobs`,
      [cleanRepoId]
    );
    return {
      files: Number(row?.files ?? 0),
      defs: Number(row?.defs ?? 0),
      refs: Number(row?.refs ?? 0),
      jobs: Number(row?.jobs ?? 0),
    };
  }

  async lookupSymbol(symbolHash: Buffer): Promise<SymbolLookup> {
    const hashBuf = toBufferBytea(symbolHash);
    const [defs, refs] = await Promise.all([
      this.q<{
        repo_id: string;
        file_path: string;
        symbol_norm: string;
        node_id: string;
        kind: string | null;
      }>(
        `SELECT repo_id, file_path, symbol_norm, node_id, kind
         FROM ${this.quotedSchema}.symbol_defs
         WHERE symbol_hash = $1::bytea
         ORDER BY repo_id ASC, file_path ASC`,
        [hashBuf]
      ),
      this.q<{
        repo_id: string;
        file_path: string;
        symbol_norm: string;
        edge_kind: string;
        node_id: string;
        occ_count: number;
        first_line: number | null;
      }>(
        `SELECT repo_id, file_path, symbol_norm, edge_kind, node_id, occ_count, first_line
         FROM ${this.quotedSchema}.symbol_refs
         WHERE symbol_hash = $1::bytea
         ORDER BY repo_id ASC, file_path ASC, edge_kind ASC`,
        [hashBuf]
      ),
    ]);

    return {
      defs: defs.map((d) => ({
        repoId: d.repo_id,
        filePath: d.file_path,
        symbolNorm: d.symbol_norm,
        nodeId: d.node_id,
        kind: d.kind ?? null,
      })),
      refs: refs.map((r) => ({
        repoId: r.repo_id,
        filePath: r.file_path,
        symbolNorm: r.symbol_norm,
        edgeKind: r.edge_kind,
        nodeId: r.node_id,
        occCount: Number(r.occ_count),
        firstLine: r.first_line == null ? null : Number(r.first_line),
      })),
    };
  }
}

export function openPostgresRegistryStore(cfg: RegistryConfig): PostgresRegistryStore {
  return PostgresRegistryStore.open(cfg);
}

export function createPostgresRegistryStore(cfg: RegistryConfig): Promise<PostgresRegistryStore> {
  return PostgresRegistryStore.create(cfg);
}

export function openOrCreatePostgresRegistryStore(
  cfg: RegistryConfig
): Promise<PostgresRegistryStore> {
  return PostgresRegistryStore.openOrCreate(cfg);
}

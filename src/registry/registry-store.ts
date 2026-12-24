/**
 * Copyright 2026 Google LLC
 *
 * Use of this source code is governed by an MIT-style
 * license that can be found in the LICENSE file or at
 * https://opensource.org/licenses/MIT.
 */

/**
 * RegistryStore — the registry database's data plane (registry design §2 +
 * §4.1 step 7; phase 2 of the implementation plan).
 *
 * Write model: BatchWrite, ONE MUTATION GROUP PER FILE — the group deletes
 * the file's old symbol rows, inserts the new ones, and upserts the file's
 * `registry_files` receipt, atomically as a unit (a receipt never exists
 * without its data). At-least-once + delete-then-insert of identical content
 * = idempotent replay. NOTE one deliberate deviation from the design text:
 * the Node client's MutationGroup deletes by KEYS, not ranges, so the push
 * pre-reads the changed files' existing symbol keys in one interleave-local
 * query and deletes them explicitly — same semantics as the blind range
 * delete, one extra read per push. Revisit only if that read ever shows up
 * in a profile.
 *
 * The ledger tables exist in the schema but have NO writers here — phase 3
 * owns them. `beforeRequest` is the fenced-read seam phase 3 fills in.
 */
import * as fs from 'fs';
import * as path from 'path';
import {
  createSpannerClient,
  ensureProfileHealthy,
  loadSpannerModule,
  recordProfileRpcError,
  withOmniHealthWatch,
  type SpannerClient,
  type SpannerDatabase,
  type SpannerModule,
  type SpannerMutationGroup,
  type SpannerRwTransaction,
} from '../db/spanner-client';
import {
  toConnectionProfile,
  type SpannerBackendKind,
  type SpannerConnectionProfile,
} from '../db/connection-profile';
import {
  chunkByBudget,
  resolveByteBudget,
  withByteMeter,
  SPANNER_REQUEST_HARD_LIMIT,
  jitteredBackoffMs,
  runBatchWriteChunkWithRetry,
  type GroupTargetMeta,
} from '../db/batch-budget';
import { createPostgresRegistryStore, openOrCreatePostgresRegistryStore, openPostgresRegistryStore } from '../backends/postgres/postgres-registry-store';

/**
 * Sentinel `registry_files.fingerprint` written before flushing split data
 * chunks for an oversized file (`estMods > MAX_GROUP_MODS`). Guarantees that
 * if a crash occurs after partial `symbol_defs`/`symbol_refs` chunks commit
 * (and even if the file is deleted, excluded, or reverted before the next run),
 * the file stays present in `receipts` with a non-matching fingerprint so the
 * next run either re-pushes it (`changed`) or purges its partial rows (`removed`).
 */
export const PENDING_RECEIPT_FINGERPRINT = '__pending__';

// Exact Spanner mutation counts measured via `returnCommitStats: true`:
// - symbol_defs upsert: 11 (7 base cols + 4 defs_by_symbol index cols)
// - symbol_refs upsert: 14 (9 base cols + 5 refs_by_symbol index cols)
// - symbol_defs / symbol_refs delete: 2 (1 base key + 1 index key)
// - registry_files upsert/delete: 3 (3 base cols)
const MODS_PER_DEF_UPSERT = 11;
const MODS_PER_REF_UPSERT = 14;
const MODS_PER_DEF_DELETE = 2;
const MODS_PER_REF_DELETE = 2;
const MODS_PER_RECEIPT = 3;

/**
 * Resolve the per-`MutationGroup` mutation budget for registry pushes, clamped
 * to `[100, 60_000]` (Spanner's hard server limit is `80,000` mutations per
 * group including secondary-index writes). The `100` floor is a test hook
 * allowing deterministic receipt-last split testing on small fixtures.
 */
export function resolveRegistryMaxGroupMods(env: NodeJS.ProcessEnv = process.env): number {
  const DEFAULT = 40_000;
  const raw = env.SPANNERCG_REGISTRY_MAX_GROUP_MODS;
  if (!raw) return DEFAULT;
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT;
  return Math.min(60_000, Math.max(100, Math.trunc(n)));
}

export interface RegistryConfig {
  backend: SpannerBackendKind;
  gcpProjectId?: string;
  instance: string;
  /** Default follows the design convention. */
  database?: string;
  endpoint?: string;
  postgresUrl?: string;
}

export interface RegistryFileBundle {
  path: string;
  fingerprint: string;
  defs: Array<{ symbolHash: Buffer; symbolNorm: string; symbolFull: string; nodeId: string; kind: string | null }>;
  refs: Array<{ symbolHash: Buffer; symbolNorm: string; symbolFull: string; edgeKind: string; nodeId: string; occCount: number; firstLine: number | null }>;
}

/** Raw `repos` row as the portal reads it (Spanner JSON mode: timestamps are
 *  ISO strings, ARRAY<STRING> is a JS array). */
export interface RegistryRepoRow {
  repo_id: string;
  git_remote: string | null;
  default_branch: string | null;
  graph_database: string;
  languages: string[] | null;
  head_sha: string | null;
  extractor_version: string | null;
  artifact_policy: string;
  writer_epoch: number;
  active_job_id: string | null;
  updated_at: string;
}

/** Raw `index_jobs` row (portal history). */
export interface RegistryJobRow {
  job_id: string;
  epoch: number;
  kind: string;
  target_sha: string;
  corpus_hash: string | null;
  state: string;
  stage_detail: string | null;
  artifact_uri: string | null;
  error_stage: string | null;
  error_message: string | null;
  worker: string | null;
  heartbeat_at: string | null;
  created_at: string;
  finished_at: string | null;
}

/** Raw `job_events` row (portal state-machine strip). */
export interface RegistryJobEventRow {
  seq: number;
  at_time: string;
  from_state: string | null;
  to_state: string;
  detail: string | null;
}

export interface SymbolLookup {
  defs: Array<{ repoId: string; filePath: string; symbolNorm: string; nodeId: string; kind: string | null }>;
  refs: Array<{ repoId: string; filePath: string; symbolNorm: string; edgeKind: string; nodeId: string; occCount: number; firstLine: number | null }>;
}

export const REGISTRY_DEFAULT_DATABASE = 'codegraph-registry';

export function getRegistrySchemaDDL(): string[] {
  const file = path.join(__dirname, 'schema.registry.sql');
  const sql = fs.readFileSync(file, 'utf8');
  return sql
    .split('\n')
    .filter((l) => !l.trim().startsWith('--'))
    .join('\n')
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/** RPC deadline for reads — same rationale as the graph store: a wedged
 *  stream must never park a push forever. */
const READ_TIMEOUT_MS = 60_000;

export class RegistryStore {
  /** Per-group serialized-size estimates and `{ table, key }` target metadata,
   *  recorded as groups are built. */
  private readonly groupBytes = new WeakMap<SpannerMutationGroup, number>();
  private readonly groupTargets = new WeakMap<SpannerMutationGroup, GroupTargetMeta[]>();

  private newGroup(build: (g: SpannerMutationGroup) => void): SpannerMutationGroup {
    const g = new this.mod.MutationGroup();
    let bytes = 0;
    const targets: GroupTargetMeta[] = [];
    build(withByteMeter(g, (n) => { bytes += n; }, { onMutation: (m) => targets.push(m) }));
    this.groupBytes.set(g, bytes);
    this.groupTargets.set(g, targets);
    return g;
  }

  private constructor(
    private readonly mod: SpannerModule,
    private readonly client: SpannerClient,
    private readonly db: SpannerDatabase,
    private readonly profile: SpannerConnectionProfile
  ) {}

  private async ensureReady(): Promise<void> {
    await ensureProfileHealthy(this.profile);
  }

  private onRpcError(err: unknown): void {
    recordProfileRpcError(this.profile, err);
  }

  async runTransaction<T>(fn: (txn: SpannerRwTransaction) => Promise<T>): Promise<T> {
    await this.ensureReady();
    try {
      return await this.db.runTransactionAsync(fn);
    } catch (err) {
      this.onRpcError(err);
      throw err;
    }
  }

  static open(cfg: RegistryConfig): RegistryStore {
    if (cfg.backend === 'postgres') return openPostgresRegistryStore(cfg) as unknown as RegistryStore;
    const mod = loadSpannerModule();
    const profile = toConnectionProfile(cfg);
    const client = createSpannerClient(profile, { mod });
    const db = client.instance(profile.instance).database(cfg.database ?? REGISTRY_DEFAULT_DATABASE);
    return new RegistryStore(mod, client, db, profile);
  }

  /** Create the registry database (schema included) and open a store on it. */
  static async create(cfg: RegistryConfig): Promise<RegistryStore> {
    if (cfg.backend === 'postgres') return (await createPostgresRegistryStore(cfg)) as unknown as RegistryStore;
    const mod = loadSpannerModule();
    const profile = toConnectionProfile(cfg);
    const client = createSpannerClient(profile, { mod });
    const db = client.instance(profile.instance).database(cfg.database ?? REGISTRY_DEFAULT_DATABASE);
    await ensureProfileHealthy(profile);
    try {
      const [, operation] = await db.create({ schema: getRegistrySchemaDDL() });
      await operation.promise();
    } catch (err) {
      recordProfileRpcError(profile, err);
      throw err;
    }
    return new RegistryStore(mod, client, db, profile);
  }

  /** Open, creating the database when it doesn't exist (NOT_FOUND probe —
   *  same pattern as openOrCreateSpannerStore). */
  static async openOrCreate(cfg: RegistryConfig): Promise<RegistryStore> {
    if (cfg.backend === 'postgres') return (await openOrCreatePostgresRegistryStore(cfg)) as unknown as RegistryStore;
    const store = RegistryStore.open(cfg);
    try {
      await store.q('SELECT 1 AS one FROM repos LIMIT 1');
      return store;
    } catch (err) {
      const code = (err as { code?: number }).code;
      if (code !== 5) throw err;
      await store.close().catch(() => undefined);
      return RegistryStore.create(cfg);
    }
  }

  async dropDatabase(): Promise<void> {
    await this.ensureReady();
    try {
      await this.db.delete();
    } catch (err) {
      this.onRpcError(err);
      throw err;
    }
  }

  async close(): Promise<void> {
    await this.db.close();
    this.client.close();
  }

  private async q<T>(sql: string, params?: Record<string, unknown>): Promise<T[]> {
    await this.ensureReady();
    try {
      const [rows] = await withOmniHealthWatch(this.profile, () =>
        this.db.run({ sql, params, json: true, gaxOptions: { timeout: READ_TIMEOUT_MS } })
      );
      return rows as T[];
    } catch (err) {
      this.onRpcError(err);
      throw err;
    }
  }

  /**
   * Register a repo (idempotent; never clobbers coordination state). INSERT
   * first; on ALREADY_EXISTS refresh only the benign directory fields —
   * writer_epoch/active_job_id/head_sha belong to the phase-3 protocol.
   */
  async ensureRepo(repoId: string, info: { graphDatabase: string; gitRemote?: string; defaultBranch?: string }): Promise<void> {
    await this.ensureReady();
    try {
      await this.db.table('repos').insert({
        repo_id: repoId,
        graph_database: info.graphDatabase,
        git_remote: info.gitRemote ?? null,
        default_branch: info.defaultBranch ?? null,
        writer_epoch: 0,
        updated_at: 'spanner.commit_timestamp()',
      });
    } catch (err) {
      this.onRpcError(err);
      if ((err as { code?: number }).code !== 6) throw err; // 6 = ALREADY_EXISTS
      // update, not upsert: insertOrUpdate treats rows as potentially-new and
      // demands every NOT NULL column — clobbering writer_epoch. The row
      // provably exists here.
      try {
        await this.db.table('repos').update({
          repo_id: repoId,
          graph_database: info.graphDatabase,
          updated_at: 'spanner.commit_timestamp()',
        });
      } catch (updateErr) {
        this.onRpcError(updateErr);
        throw updateErr;
      }
    }
  }

  /** head_sha as the registry records it (null when no job has completed). */
  async getRepoHeadSha(repoId: string): Promise<string | null> {
    const rows = await this.q<{ head_sha: string | null }>(
      'SELECT head_sha FROM repos WHERE repo_id = @repo', { repo: repoId }
    );
    return rows[0]?.head_sha ?? null;
  }

  // ── Portal / status read surface ──────────────────────────────────────────
  // The status portal (`spannercg status --html`) is the sole caller. These
  // are directory/history reads over the coordination tables; none touch the
  // hot push path. Timestamps come back as ISO strings (Spanner JSON mode).

  /** Every repo the instance knows, newest activity first — the portal's home
   *  directory. One row per repo; the graph_database points at where its
   *  metrics live. */
  async listRepos(): Promise<RegistryRepoRow[]> {
    return this.q<RegistryRepoRow>(
      `SELECT repo_id, git_remote, default_branch, graph_database, languages,
              head_sha, extractor_version, artifact_policy, writer_epoch,
              active_job_id, updated_at
       FROM repos ORDER BY updated_at DESC`
    );
  }

  /** Recent jobs for a repo, newest first — the pipeline history + the active
   *  job's live state. `finished_at`/`created_at` bracket the duration. */
  async listRecentJobs(repoId: string, limit = 20): Promise<RegistryJobRow[]> {
    return this.q<RegistryJobRow>(
      `SELECT job_id, epoch, kind, target_sha, corpus_hash, state, stage_detail,
              artifact_uri, error_stage, error_message, worker,
              heartbeat_at, created_at, finished_at
       FROM index_jobs WHERE repo_id = @repo
       ORDER BY created_at DESC LIMIT @lim`,
      { repo: repoId, lim: limit }
    );
  }

  /** State-transition timeline for one job — the raw state machine the portal
   *  renders as a strip (PENDING → PUSH_GRAPH → … → COMMITTED / FAILED). */
  async getJobEvents(repoId: string, jobId: string): Promise<RegistryJobEventRow[]> {
    return this.q<RegistryJobEventRow>(
      `SELECT seq, at_time, from_state, to_state, detail
       FROM job_events WHERE repo_id = @repo AND job_id = @job
       ORDER BY seq ASC`,
      { repo: repoId, job: jobId }
    );
  }

  /** The repo's receipt wall: path → fingerprint, one strong read. */
  async getRegistryFiles(repoId: string): Promise<Map<string, string>> {
    const rows = await this.q<{ file_path: string; fingerprint: string }>(
      'SELECT file_path, fingerprint FROM registry_files WHERE repo_id = @repo',
      { repo: repoId }
    );
    return new Map(rows.map((r) => [r.file_path, r.fingerprint]));
  }

  /** Existing symbol-row keys for a set of files — the pre-read that feeds
   *  keyed deletes inside each file's mutation group. Interleave-local. */
  async getExistingSymbolKeys(repoId: string, paths: string[]): Promise<{
    defKeys: Map<string, Buffer[]>;
    refKeys: Map<string, Array<{ hash: Buffer; edgeKind: string }>>;
  }> {
    const defKeys = new Map<string, Buffer[]>();
    const refKeys = new Map<string, Array<{ hash: Buffer; edgeKind: string }>>();
    for (let i = 0; i < paths.length; i += 500) {
      const batch = paths.slice(i, i + 500);
      const defs = await this.q<{ file_path: string; symbol_hash: string }>(
        'SELECT file_path, symbol_hash FROM symbol_defs WHERE repo_id = @repo AND file_path IN UNNEST(@paths)',
        { repo: repoId, paths: batch }
      );
      for (const d of defs) {
        let list = defKeys.get(d.file_path);
        if (!list) defKeys.set(d.file_path, (list = []));
        list.push(Buffer.from(d.symbol_hash, 'base64')); // JSON mode returns BYTES base64
      }
      const refs = await this.q<{ file_path: string; symbol_hash: string; edge_kind: string }>(
        'SELECT file_path, symbol_hash, edge_kind FROM symbol_refs WHERE repo_id = @repo AND file_path IN UNNEST(@paths)',
        { repo: repoId, paths: batch }
      );
      for (const r of refs) {
        let list = refKeys.get(r.file_path);
        if (!list) refKeys.set(r.file_path, (list = []));
        list.push({ hash: Buffer.from(r.symbol_hash, 'base64'), edgeKind: r.edge_kind });
      }
    }
    return { defKeys, refKeys };
  }

  /**
   * Push file bundles: normally one atomic mutation group per file (stale
   * deletes → batched upserts → receipt). If a symbol-dense generated file's
   * estimated mutation count exceeds `MAX_GROUP_MODS` (default 40,000 vs
   * Spanner's 80,000 hard per-group limit), its key-disjoint stale deletes and
   * symbol upserts are split into bounded data groups and flushed via a prior
   * `batchWrite` BEFORE its `registry_files` receipt is written (receipt-last).
   * `beforeRequest` runs before every BatchWrite attempt (including retries).
   */
  async pushFileBundles(
    repoId: string,
    bundles: RegistryFileBundle[],
    removed: string[],
    existing: Awaited<ReturnType<RegistryStore['getExistingSymbolKeys']>>,
    beforeRequest?: () => Promise<void>
  ): Promise<void> {
    const MAX_GROUP_MODS = resolveRegistryMaxGroupMods();
    const maxDefDeletes = Math.max(1, Math.floor(MAX_GROUP_MODS / MODS_PER_DEF_DELETE));
    const maxRefDeletes = Math.max(1, Math.floor(MAX_GROUP_MODS / MODS_PER_REF_DELETE));
    const maxDefUpserts = Math.max(1, Math.floor(MAX_GROUP_MODS / MODS_PER_DEF_UPSERT));
    const maxRefUpserts = Math.max(1, Math.floor(MAX_GROUP_MODS / MODS_PER_REF_UPSERT));

    const pendingReceiptGroups: SpannerMutationGroup[] = [];
    const preReceiptDataGroups: SpannerMutationGroup[] = [];
    const mainGroups: SpannerMutationGroup[] = [];

    const pushChunked = <T>(items: T[], size: number, fn: (g: SpannerMutationGroup, slice: T[]) => void): void => {
      for (let i = 0; i < items.length; i += size) {
        const slice = items.slice(i, i + size);
        preReceiptDataGroups.push(this.newGroup((g) => fn(g, slice)));
      }
    };

    for (const b of bundles) {
      const newDefHex = new Set(b.defs.map((d) => d.symbolHash.toString('hex')));
      const staleDefs = (existing.defKeys.get(b.path) ?? []).filter((h) => !newDefHex.has(h.toString('hex')));
      const newRefKey = new Set(b.refs.map((r) => `${r.symbolHash.toString('hex')}|${r.edgeKind}`));
      const staleRefs = (existing.refKeys.get(b.path) ?? []).filter(
        (r) => !newRefKey.has(`${r.hash.toString('hex')}|${r.edgeKind}`)
      );

      // Every row object in a batched table upsert MUST have identical keys
      // (`@google-cloud/spanner` derives column names from `rows[0]`).
      const defRows = b.defs.map((d) => ({
        repo_id: repoId,
        file_path: b.path,
        symbol_hash: d.symbolHash,
        symbol_norm: d.symbolNorm,
        symbol_full: d.symbolFull,
        node_id: d.nodeId,
        kind: d.kind,
      }));
      const refRows = b.refs.map((r) => ({
        repo_id: repoId,
        file_path: b.path,
        symbol_hash: r.symbolHash,
        edge_kind: r.edgeKind,
        symbol_norm: r.symbolNorm,
        version_ref: null,
        node_id: r.nodeId,
        occ_count: r.occCount,
        first_line: r.firstLine,
      }));

      const estMods =
        staleDefs.length * MODS_PER_DEF_DELETE +
        staleRefs.length * MODS_PER_REF_DELETE +
        defRows.length * MODS_PER_DEF_UPSERT +
        refRows.length * MODS_PER_REF_UPSERT +
        MODS_PER_RECEIPT;

      if (estMods <= MAX_GROUP_MODS) {
        mainGroups.push(this.newGroup((g) => {
          if (staleDefs.length > 0) g.deleteRows('symbol_defs', staleDefs.map((h) => [repoId, b.path, h]));
          if (staleRefs.length > 0) g.deleteRows('symbol_refs', staleRefs.map((r) => [repoId, b.path, r.hash, r.edgeKind]));
          // upsert, not insert: BatchWrite is at-least-once and has no replay protection.
          if (defRows.length > 0) g.upsert('symbol_defs', defRows);
          if (refRows.length > 0) g.upsert('symbol_refs', refRows);
          g.upsert('registry_files', { repo_id: repoId, file_path: b.path, fingerprint: b.fingerprint });
        }));
      } else {
        // Oversized file: stamp a sentinel receipt (`__pending__`) BEFORE any
        // key-disjoint data chunk commits, then overwrite with `b.fingerprint`
        // in `mainGroups`. If a crash occurs mid-flush and the file is later
        // deleted/excluded (or reverted), `receipts.has(b.path)` ensures
        // `removed` purges all partial `symbol_defs`/`symbol_refs` rows (and
        // `receipts.get(b.path) !== fp` forces `changed` when retained).
        pendingReceiptGroups.push(this.newGroup((g) => {
          g.upsert('registry_files', {
            repo_id: repoId,
            file_path: b.path,
            fingerprint: PENDING_RECEIPT_FINGERPRINT,
          });
        }));
        pushChunked(staleDefs, maxDefDeletes, (g, s) => g.deleteRows('symbol_defs', s.map((h) => [repoId, b.path, h])));
        pushChunked(staleRefs, maxRefDeletes, (g, s) => g.deleteRows('symbol_refs', s.map((r) => [repoId, b.path, r.hash, r.edgeKind])));
        pushChunked(defRows, maxDefUpserts, (g, s) => g.upsert('symbol_defs', s));
        pushChunked(refRows, maxRefUpserts, (g, s) => g.upsert('symbol_refs', s));
        mainGroups.push(this.newGroup((g) => {
          g.upsert('registry_files', { repo_id: repoId, file_path: b.path, fingerprint: b.fingerprint });
        }));
      }
    }

    for (const p of removed) {
      const oldDefs = existing.defKeys.get(p) ?? [];
      const oldRefs = existing.refKeys.get(p) ?? [];
      const estMods =
        oldDefs.length * MODS_PER_DEF_DELETE +
        oldRefs.length * MODS_PER_REF_DELETE +
        MODS_PER_RECEIPT;
      if (estMods <= MAX_GROUP_MODS) {
        mainGroups.push(this.newGroup((g) => {
          if (oldDefs.length > 0) g.deleteRows('symbol_defs', oldDefs.map((h) => [repoId, p, h]));
          if (oldRefs.length > 0) g.deleteRows('symbol_refs', oldRefs.map((r) => [repoId, p, r.hash, r.edgeKind]));
          g.deleteRows('registry_files', [[repoId, p]]);
        }));
      } else {
        pushChunked(oldDefs, maxDefDeletes, (g, s) => g.deleteRows('symbol_defs', s.map((h) => [repoId, p, h])));
        pushChunked(oldRefs, maxRefDeletes, (g, s) => g.deleteRows('symbol_refs', s.map((r) => [repoId, p, r.hash, r.edgeKind])));
        mainGroups.push(this.newGroup((g) => {
          g.deleteRows('registry_files', [[repoId, p]]);
        }));
      }
    }

    const requestCounter = { sent: 0 };
    if (pendingReceiptGroups.length > 0) {
      await this.batchWrite(pendingReceiptGroups, beforeRequest, { requestCounter });
    }
    if (preReceiptDataGroups.length > 0) {
      await this.batchWrite(preReceiptDataGroups, beforeRequest, { requestCounter });
    }
    await this.batchWrite(mainGroups, beforeRequest, { requestCounter });
  }

  /**
   * Repo purge (F11): bottom-up chunked deletes — NEVER one cascading
   * parent delete, which at scale blows the per-commit mutation budget and
   * aborts atomically. Children first (symbol_refs → symbol_defs →
   * registry_files → job children ride index_jobs' cascade at chunk scale),
   * root row last. ON DELETE CASCADE remains a residue guard only.
   */
  async purgeRepo(
    repoId: string,
    onProgress?: (table: string, deleted: number) => void
  ): Promise<{ refs: number; defs: number; files: number; jobs: number }> {
    // Each page: one bounded key read, then delete groups of ≤500 keys shipped
    // through batchWrite — which already fans requests across
    // SPANNERCG_REGISTRY_CONCURRENCY streams with transient retry. Deletes are
    // idempotent, so at-least-once replays and crash re-runs both converge;
    // the loop re-reads until the table is empty for the repo.
    const drain = async (
      table: string,
      keySql: string,
      toKey: (r: Record<string, unknown>) => Array<string | number | Buffer>
    ): Promise<number> => {
      let total = 0;
      for (;;) {
        const rows = await this.q<Record<string, unknown>>(keySql, { repo: repoId });
        if (rows.length === 0) return total;
        // Graph-store BatchWrite convention: ONE row per mutation group —
        // the group is only the unit of atomicity/retry, the server batches
        // internally, and single-key groups give the finest partial-failure
        // reporting (and bound each group's cascade: a job row's group
        // carries just its own children). Pack MANY groups per request and
        // ceil-split the page across the sender's concurrent streams — with
        // the registry's default packing (500 fat per-file groups/request,
        // tuned for the push path) a whole page fit ONE request and the
        // multi-stream dispatch never engaged.
        const groups: SpannerMutationGroup[] = rows.map((r) =>
          this.newGroup((g) => g.deleteRows(table, [toKey(r)]))
        );
        const streams = Math.max(1, Number(process.env.SPANNERCG_REGISTRY_CONCURRENCY ?? 6) || 6);
        await this.batchWrite(groups, undefined, {
          groupsPerRequest: Math.min(10_000, Math.max(1, Math.ceil(groups.length / streams))),
        });
        total += rows.length;
        onProgress?.(table, total);
      }
    };
    const b64 = (v: unknown): Buffer => Buffer.from(v as string, 'base64');
    const refs = await drain('symbol_refs',
      'SELECT file_path, symbol_hash, edge_kind FROM symbol_refs WHERE repo_id = @repo LIMIT 20000',
      (r) => [repoId, r.file_path as string, b64(r.symbol_hash), r.edge_kind as string]);
    const defs = await drain('symbol_defs',
      'SELECT file_path, symbol_hash FROM symbol_defs WHERE repo_id = @repo LIMIT 20000',
      (r) => [repoId, r.file_path as string, b64(r.symbol_hash)]);
    const files = await drain('registry_files',
      'SELECT file_path FROM registry_files WHERE repo_id = @repo LIMIT 20000',
      (r) => [repoId, r.file_path as string]);
    const jobs = await drain('index_jobs',
      'SELECT job_id FROM index_jobs WHERE repo_id = @repo LIMIT 100',
      (r) => [repoId, r.job_id as string]); // job children cascade per-chunk
    await this.runTransaction(async (txn) => {
      txn.deleteRows('repos', [[repoId]]);
      await txn.commit();
    });
    return { refs, defs, files, jobs };
  }

  /** One repos row, or null. The drop planner's identity read. */
  async getRepo(repoId: string): Promise<RegistryRepoRow | null> {
    const rows = await this.q<RegistryRepoRow>(
      `SELECT repo_id, git_remote, default_branch, graph_database, languages,
              head_sha, extractor_version, artifact_policy, writer_epoch,
              active_job_id, updated_at
       FROM repos WHERE repo_id = @repo`,
      { repo: repoId }
    );
    return rows[0] ?? null;
  }

  /** Row counts across the repo's registry tables — the drop confirmation's
   *  "what dies" numbers. Cheap aggregates over interleave-local rows. */
  async countRepoData(repoId: string): Promise<{ files: number; defs: number; refs: number; jobs: number }> {
    const one = async (table: string): Promise<number> => {
      const r = await this.q<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table} WHERE repo_id = @repo`, { repo: repoId });
      return Number(r[0]?.n ?? 0);
    };
    const [files, defs, refs, jobs] = await Promise.all([
      one('registry_files'), one('symbol_defs'), one('symbol_refs'), one('index_jobs'),
    ]);
    return { files, defs, refs, jobs };
  }

  /** The cross-repo read surface (minimal, for validation): who defines /
   *  uses these symbol hashes, fleet-wide via the two global indexes. */
  async lookupSymbol(symbolHash: Buffer): Promise<SymbolLookup> {
    const defs = await this.q<{ repo_id: string; file_path: string; symbol_norm: string; node_id: string; kind: string | null }>(
      `SELECT repo_id, file_path, symbol_norm, node_id, kind
       FROM symbol_defs@{FORCE_INDEX=defs_by_symbol} WHERE symbol_hash = @h`,
      { h: symbolHash }
    );
    const refs = await this.q<{ repo_id: string; file_path: string; symbol_norm: string; edge_kind: string; node_id: string; occ_count: number; first_line: number | null }>(
      `SELECT repo_id, file_path, symbol_norm, edge_kind, node_id, occ_count, first_line
       FROM symbol_refs@{FORCE_INDEX=refs_by_symbol} WHERE symbol_hash = @h`,
      { h: symbolHash }
    );
    return {
      defs: defs.map((d) => ({ repoId: d.repo_id, filePath: d.file_path, symbolNorm: d.symbol_norm, nodeId: d.node_id, kind: d.kind ?? null })),
      refs: refs.map((r) => ({ repoId: r.repo_id, filePath: r.file_path, symbolNorm: r.symbol_norm, edgeKind: r.edge_kind, nodeId: r.node_id, occCount: Number(r.occ_count), firstLine: r.first_line === null ? null : Number(r.first_line) })),
    };
  }

  /** BatchWrite with subset-only transient retry and `{ table, key }` failure
   *  diagnostics. `SPANNERCG_TEST_REGISTRY_FAIL_AFTER=<n>` is the phase-4-style
   *  crash seam: throws before request `n+1` (inert unless set). */
  private async batchWrite(
    groups: SpannerMutationGroup[],
    beforeRequest?: () => Promise<void>,
    opts?: { groupsPerRequest?: number; requestCounter?: { sent: number } }
  ): Promise<void> {
    if (groups.length === 0) return;
    const PER_REQUEST = Math.max(1, opts?.groupsPerRequest ?? Number(process.env.SPANNERCG_REGISTRY_GROUPS ?? 500));
    // Byte side of the request budget — same rationale (and env knob) as the
    // graph store's batchWrite: Spanner rejects requests over 100MiB, and
    // per-file groups can be fat. Sizes recorded at group construction.
    const MAX_BYTES = resolveByteBudget();
    const sizeOf = (g: SpannerMutationGroup): number => this.groupBytes.get(g) ?? 1024;
    for (const g of groups) {
      const est = sizeOf(g);
      if (est > SPANNER_REQUEST_HARD_LIMIT * 0.95) {
        throw new Error(
          `A single registry mutation group is ~${Math.round(est / 1024 / 1024)}MB — over Spanner's 100MiB ` +
          `per-request limit and impossible to send. This indicates one file with an enormous symbol set; please report it.`
        );
      }
    }
    const failAfter = process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER !== undefined
      ? Number(process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER) : null;
    // Concurrent request dispatch (task #41): per-file mutation groups are
    // INDEPENDENT — each group carries its own receipt last — so request
    // ordering is irrelevant to convergence, and sequential dispatch paced
    // the IntelliJ-scale symbol push (~600K defs + ~720K refs ≈ 7 min) by
    // round-trips while the server idled. failAfter forces concurrency 1 so
    // the failure-injection seams keep deterministic request counts.
    const CONCURRENCY = failAfter !== null
      ? 1
      : Math.max(1, Number(process.env.SPANNERCG_REGISTRY_CONCURRENCY ?? 6) || 6);
    const chunks = chunkByBudget(groups, sizeOf, PER_REQUEST, MAX_BYTES);
    const counter = opts?.requestCounter ?? { sent: 0 };
    let next = 0;
    const worker = async (): Promise<void> => {
      for (;;) {
        const idx = next++;
        if (idx >= chunks.length) return;
        if (failAfter !== null && counter.sent >= failAfter) {
          // Throw (not exit): callers see the same "push died here" shape while
          // in-process invariant tests stay runnable; phase 4's harness does
          // real process kills at the job level.
          throw new Error(`SPANNERCG_TEST_REGISTRY_FAIL_AFTER tripped after ${counter.sent} requests`);
        }
        await runBatchWriteChunkWithRetry({
          label: 'registry',
          chunk: chunks[idx]!,
          maxAttempts: 4,
          backoffMs: (attempt) => jitteredBackoffMs(attempt),
          beforeAttempt: async () => {
            if (beforeRequest) await beforeRequest();
            await this.ensureReady();
          },
          openStream: (reqGroups) => this.db.batchWriteAtLeastOnce(reqGroups),
          onRpcError: (err) => this.onRpcError(err),
          getGroupTargets: (g) => this.groupTargets.get(g),
        });
        counter.sent++;
      }
    };
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, chunks.length) }, () => worker()));
  }
}

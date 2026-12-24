/**
 * Copyright 2026 Google LLC
 *
 * Use of this source code is governed by an MIT-style
 * license that can be found in the LICENSE file or at
 * https://opensource.org/licenses/MIT.
 */

/**
 * Cloud Spanner implementation of the async `GraphStore` driver interface —
 * the READ path (phase 2 of docs/design/spanner-backend.md).
 *
 * Design constraints this file answers to:
 * - Spanner is a network database: every query is a round trip, so the
 *   traversal-facing methods are the batched ones (`getNodesByIds`,
 *   `getEdgesForNodes`) and callers are expected to use them per BFS level,
 *   never per node.
 * - Ordering contract: `getEdgesForNodes` returns each direction ordered
 *   `(node, kind, …)` — the same kind-first order the SQLite composite
 *   indexes produce. Traversal dedups parallel edges by "first edge per node
 *   wins", so kind order is behavior, not cosmetics (a synthesized
 *   `calls`/heuristic edge must win over a plain `references` edge).
 *   Within `(node, kind)` the tiebreak is the PK (target, line, col) rather
 *   than SQLite's insertion rowid — deterministic, and no consumer depends
 *   on within-kind order.
 * - The schema (schema.spanner.sql) stores edges INTERLEAVED in their source
 *   node with the parent-key column named `id`; every edge SELECT aliases
 *   `id AS source` so the row shape the mappers see matches SQLite's.
 * - Full-text search is ported in phase 4. Until then `searchNodes` is an
 *   honest LIKE-based interim (exact > prefix > substring), which is enough
 *   for the exact/prefix probes the read-path parity tests exercise — NOT
 *   bm25 parity.
 *
 * The @google-cloud/spanner client is lazy-required so simply importing this
 * module (e.g. from the driver barrel) never loads grpc; constructing a
 * store without the dependency installed fails with an actionable message.
 */

import * as fs from 'fs';
import * as path from 'path';
import { createHash } from 'crypto';
import {
  Node,
  Edge,
  NodeKind,
  EdgeKind,
  Language,
  FileRecord,
  SearchOptions,
  SearchResult,
  GraphStats,
  UnresolvedReference,
} from '../types';
import type { GraphStore } from './driver';
import {
  chunkByBudget,
  resolveByteBudget,
  withByteMeter,
  SPANNER_REQUEST_HARD_LIMIT,
  isRetryableSpannerError,
  jitteredBackoffMs,
  runBatchWriteChunkWithRetry,
  type GroupTargetMeta,
} from './batch-budget';
import { SpannerBackendError } from '../errors';
import { isLowValueFile } from './queries';
import { SearchShim, ShimNodeRow } from './search-shim';

/**
 * Spanner caps every index key at 8,192 BYTES (table and secondary index
 * alike), and generated/minified code produces identifiers far past that —
 * observed on intellij-community: a 43,013-byte reference_name landed in
 * idx_unresolved_from_name and killed the entire push. Clamp every indexed
 * string at the row-mapping choke point. Deterministic (pure truncation), so
 * sync and fresh index map to identical remote rows; local SQLite keeps the
 * exact value — only the pathological tail is lost remotely, and no real
 * code identifier is anywhere near the budget.
 */
export function clampIndexedString(s: string, maxBytes = 2000): string {
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  let out = s.slice(0, maxBytes); // UTF-16→UTF-8 is ≥1 byte per code unit, so this only overshoots
  while (Buffer.byteLength(out, 'utf8') > maxBytes) {
    const over = Buffer.byteLength(out, 'utf8') - maxBytes;
    out = out.slice(0, -Math.max(1, Math.ceil(over / 4)));
  }
  // Never end on a lone high surrogate (a slice can split a pair).
  const last = out.charCodeAt(out.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) out = out.slice(0, -1);
  return out;
}
import { splitIdentifierSegments } from '../search/identifier-segments';
import { kindBonus, nameMatchBonus, scorePathRelevance } from '../search/query-utils';
import { parseQuery, boundedEditDistance } from '../search/query-parser';
import {
  toConnectionProfile,
  type SpannerBackendKind,
  type SpannerConnectionProfile,
} from './connection-profile';
import { createPostgresGraphStore, openPostgresGraphStore } from '../backends/postgres/postgres-graph-store';
import {
  createSpannerClient,
  ensureProfileHealthy,
  loadSpannerClient,
  loadSpannerModule,
  recordProfileRpcError,
  withOmniHealthWatch,
  type SpannerClient,
  type SpannerDatabase,
  type SpannerDatabaseAdminClient,
  type SpannerInstance,
  type SpannerModule,
  type SpannerMutationGroup,
  type SpannerRwTransaction,
} from './spanner-client';

export {
  createSpannerClient,
  loadSpannerClient,
  loadSpannerModule,
  type SpannerClient,
  type SpannerDatabase,
  type SpannerDatabaseAdminClient,
  type SpannerInstance,
  type SpannerModule,
  type SpannerMutationGroup,
  type SpannerRwTransaction,
};

/** Connection coordinates for one project database. */
export interface SpannerStoreOptions {
  /** Backend kind ('cloud' for Google Cloud Spanner, or 'omni' for local Spanner Omni). */
  backend: SpannerBackendKind;
  /** GCP project id. Falls back to the client's ADC default when omitted. */
  gcpProjectId?: string;
  /** Spanner instance id, e.g. `spannercg-spanner` or `default`. */
  instance: string;
  /** Database id, e.g. `cg-myrepo-1a2b3c4d`. */
  database: string;
  /** Local Spanner Omni endpoint (`host:port` on loopback, e.g. `localhost:15000`).
   *  Connects PLAINTEXT with no credentials — local loopback only. */
  endpoint?: string;
  postgresUrl?: string;
}

/**
 * The Spanner DDL statements for a SpannerCG project database, read from
 * schema.spanner.sql (which copy-assets ships next to this file in dist/).
 * Statements are `;`-separated with `--` line comments stripped.
 */
export function getSpannerSchemaDDL(): string[] {
  const schemaPath = path.join(__dirname, 'schema.spanner.sql');
  const raw = fs.readFileSync(schemaPath, 'utf8');
  const noComments = raw
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('--'))
    .join('\n');
  return noComments
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/** Row shapes coming back from Spanner (json: true). */
interface SpannerNodeRow {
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

interface SpannerEdgeRow {
  source: string;
  target: string;
  kind: string;
  line: number | null;
  col: number | null;
  provenance: string | null;
  metadata: string | null;
}

interface SpannerFileRow {
  path: string;
  content_hash: string;
  language: string;
  size: number;
  modified_at: number;
  indexed_at: number;
  node_count: number | null;
  errors: string | null;
}

function safeJsonParse<T>(text: string, fallback: T): T {
  try {
    return JSON.parse(text) as T;
  } catch {
    return fallback;
  }
}

/**
 * Inline an integer into SQL. LIMIT/OFFSET require INT64, but the client
 * sends plain JS numbers as FLOAT64 params — inlining sidesteps the type
 * mismatch. Only ever used for internal numeric knobs (limits, offsets),
 * never user strings; Math.trunc + Number guard keeps it injection-proof.
 */
function intLit(n: number): string {
  if (!Number.isFinite(n)) throw new Error(`non-finite SQL integer: ${n}`);
  return String(Math.trunc(n));
}

function rowToNode(row: SpannerNodeRow): Node {
  return {
    id: row.id,
    kind: row.kind as NodeKind,
    name: row.name,
    qualifiedName: row.qualified_name,
    filePath: row.file_path,
    language: row.language as Language,
    startLine: row.start_line,
    endLine: row.end_line,
    startColumn: row.start_column,
    endColumn: row.end_column,
    docstring: row.docstring ?? undefined,
    signature: row.signature ?? undefined,
    visibility: row.visibility as Node['visibility'], // null passes through — matches SQLite's mapper
    isExported: row.is_exported === true,
    isAsync: row.is_async === true,
    isStatic: row.is_static === true,
    isAbstract: row.is_abstract === true,
    decorators: row.decorators ? safeJsonParse(row.decorators, undefined) : undefined,
    typeParameters: row.type_parameters ? safeJsonParse(row.type_parameters, undefined) : undefined,
    returnType: row.return_type ?? undefined,
    updatedAt: row.updated_at,
  };
}

function rowToEdge(row: SpannerEdgeRow): Edge {
  return {
    source: row.source,
    target: row.target,
    kind: row.kind as EdgeKind,
    metadata: row.metadata ? safeJsonParse(row.metadata, undefined) : undefined,
    line: row.line ?? undefined,
    column: row.col ?? undefined,
    provenance: (row.provenance ?? undefined) as Edge['provenance'],
  };
}

function rowToFileRecord(row: SpannerFileRow): FileRecord {
  return {
    path: row.path,
    contentHash: row.content_hash,
    language: row.language as Language,
    size: row.size,
    modifiedAt: row.modified_at,
    indexedAt: row.indexed_at,
    nodeCount: row.node_count ?? 0,
    errors: row.errors ? safeJsonParse(row.errors, undefined) : undefined,
    scipDocHash: (row as { scip_doc_hash?: string | null }).scip_doc_hash ?? undefined,
    extractorVersion: (row as { extractor_version?: string | null }).extractor_version ?? undefined,
  };
}

/** Every non-generated, non-tokenlist column of `nodes` — explicit because
 *  `SELECT *` would also return the stored generated column `name_lower`
 *  (harmless) but keeping the projection pinned makes row shapes stable. */
const NODE_COLS =
  'id, kind, name, qualified_name, file_path, language, start_line, end_line, ' +
  'start_column, end_column, docstring, signature, visibility, is_exported, ' +
  'is_async, is_static, is_abstract, decorators, type_parameters, return_type, ' +
  'file_seq, updated_at';

/** Edge projection: the interleave parent-key column `id` IS the source. */
const EDGE_COLS = 'id AS source, target, kind, line, col, provenance, metadata';

export class SpannerStore implements GraphStore {
  /**
   * Set once a closed-subgraph prefetch has overflowed its size cap, so later
   * requests skip a neighbourhood query whose result would be discarded again.
   * Lives here (per-process, per-database) rather than on the per-request
   * batching wrapper; a push reopens the store and resets it.
   */
  closurePrefetchUnprofitable = false;

  /** Per-process monotonic ordering counter for `unresolved_refs.seq`
   *  (`getUnresolvedRefs` orders by `seq, ref_id` for deterministic tie-breaks). */
  private refSeq = 0;

  /** Project-name tokens down-weighted in search ranking (#720) — in-process
   *  state, mirroring QueryBuilder.setProjectNameTokens. */
  private projectNameTokens: Set<string> = new Set();

  /** Graph stats, cached per process — 4 aggregate scans that answer the same
   *  thing between pushes (the graph is immutable then). Promise-typed so
   *  concurrent callers share one in-flight computation; invalidated by every
   *  write, alongside namesCache. Serving processes never write, so for them
   *  this lasts the process lifetime. */
  private statsCache: Promise<GraphStats> | null = null;

  /**
   * In-memory SQLite FTS5 search index over this graph's nodes — EXACT
   * SQLite search parity (see search-shim.ts). Built once per process from
   * one full-nodes fetch, launched in the background by
   * {@link startSearchShim} (called at attach open so it overlaps session
   * startup); every search-family method awaits it and serves from it.
   * Resolves null when disabled (SPANNERCG_NO_SEARCH_SHIM=1) or the build
   * failed — callers then keep the server-side search path. Dropped on every
   * write, like the other immutable-graph caches.
   */
  private searchShimPromise: Promise<SearchShim | null> | null = null;

  /** Kick off the background shim build (idempotent). */
  startSearchShim(): void {
    if (this.searchShimPromise) return;
    if (process.env.SPANNERCG_NO_SEARCH_SHIM === '1') {
      this.searchShimPromise = Promise.resolve(null);
      return;
    }
    this.searchShimPromise = (async (): Promise<SearchShim | null> => {
      try {
        // No size gate: the shim ALWAYS builds, so exact-parity search holds
        // at every scale. Storage tiers by size instead (SearchShim.build):
        // in-memory under 250k symbols, throwaway temp file beyond — flat
        // ~15-40MB RSS either way at large scale. The only paths that skip
        // the shim are SPANNERCG_NO_SEARCH_SHIM=1 and an FTS5-less runtime.
        const [rows, orderRaw] = await Promise.all([
          this.q<ShimNodeRow>(`SELECT ${NODE_COLS} FROM nodes`),
          this.getMetadata('agg_file_order').catch(() => null),
        ]);
        let fileOrder: string[] | null = null;
        if (orderRaw) {
          try { fileOrder = JSON.parse(orderRaw) as string[]; } catch { fileOrder = null; }
        }
        const shim = SearchShim.build(rows, fileOrder);
        shim.setProjectNameTokens(this.projectNameTokens);
        return shim;
      } catch (e) {
        // No FTS5 in this runtime, or the fetch failed — the Spanner SEARCH
        // path still answers every query, just without exact-parity ranking.
        // LOUD on purpose: at large-graph scale the fallback is drastically
        // slower and ranks differently, so a silent downgrade reads as
        // "spannercg is broken" (measured: it turned sub-second explores
        // into multi-minute ones before anyone knew why).
        console.error(
          '[SpannerCG] Search-index build FAILED — falling back to server-side approximate search ' +
          '(slower on small instances; ranking may differ from local indexes). Reason: ' +
          (e instanceof Error ? e.message : String(e))
        );
        return null;
      }
    })();
  }

  /** Await the shim, starting it lazily if attach open didn't. */
  private shimQB(): Promise<SearchShim | null> {
    this.startSearchShim();
    return this.searchShimPromise!;
  }

  /** True when the exact-parity search shim is (or becomes) available.
   *  The memory mirror routes its search family through the shim when so —
   *  still fully local, but byte-identical to SQLite instead of FTS-lite. */
  async hasSearchShim(): Promise<boolean> {
    return (await this.shimQB()) !== null;
  }

  private dropSearchShim(): void {
    const p = this.searchShimPromise;
    this.searchShimPromise = null;
    p?.then((s) => s?.close()).catch(() => undefined);
  }

  /** Distinct symbol names, cached for the fuzzy fallback; invalidated by
   *  every write (storeFileBundles / deleteFiles). */
  private namesCache: string[] | null = null;
  /** In-flight guard so concurrent fuzzy fallbacks share ONE scan (the
   *  distinct-name query is expensive and was measured running 4x/request). */
  private namesCacheInFlight: Promise<string[]> | null = null;

  setProjectNameTokens(tokens: Set<string>): void {
    this.projectNameTokens = tokens;
    // Late-bind onto an already-built (or in-flight) search shim, so ranking
    // boosts see the same tokens no matter which finished first.
    this.searchShimPromise?.then((s) => s?.setProjectNameTokens(tokens)).catch(() => undefined);
  }

  getProjectNameTokens(): Set<string> {
    return this.projectNameTokens;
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

  /** Open a store on an EXISTING project database. */
  static open(opts: SpannerStoreOptions): SpannerStore {
    if (opts.backend === 'postgres') return openPostgresGraphStore(opts) as unknown as SpannerStore;
    const mod = loadSpannerModule();
    const profile = toConnectionProfile(opts);
    const client = createSpannerClient(profile, { mod });
    const db = client.instance(profile.instance).database(opts.database);
    return new SpannerStore(mod, client, db, profile);
  }

  /**
   * Create the project database (with the SpannerCG schema) and open a store
   * on it. Slow — Spanner DDL is an async long-running operation (seconds to
   * minutes); `spannercg init --backend spanner` owns the UX for that.
   */
  static async create(opts: SpannerStoreOptions): Promise<SpannerStore> {
    if (opts.backend === 'postgres') return (await createPostgresGraphStore(opts)) as unknown as SpannerStore;
    const mod = loadSpannerModule();
    const profile = toConnectionProfile(opts);
    const client = createSpannerClient(profile, { mod });
    const db = client.instance(profile.instance).database(opts.database);
    await ensureProfileHealthy(profile);
    // Validated: both Google Cloud Spanner and Spanner Omni accept the full
    // schema including TOKENLIST columns and search index in a single DDL.
    try {
      const [, operation] = await db.create({ schema: getSpannerSchemaDDL() });
      await operation.promise();
    } catch (err) {
      recordProfileRpcError(profile, err);
      throw err;
    }
    return new SpannerStore(mod, client, db, profile);
  }

  /** Drop the underlying database. The Spanner analog of `removeDatabaseFiles`. */
  async dropDatabase(): Promise<void> {
    await this.ensureReady();
    try {
      await this.db.delete();
    } catch (err) {
      this.onRpcError(err);
      throw err;
    }
  }

  /**
   * Pre-split a table so a bulk load parallelizes from the first write. A
   * freshly created table is a single split — every write lands on one
   * server until load-based splitting reacts (minutes into a big load).
   * Keys are full or prefix PRIMARY KEY values, ascending. The caller must
   * treat failure as advisory: local Spanner Omni may not
   * implement AddSplitPoints, and a missing split point costs only warm-up
   * time. Split points expire on the server after the documented default
   * (currently 10 days) — long past any load. Returns the number added.
   */
  async addSplitPoints(table: string, keys: string[][]): Promise<number> {
    const points = keys.filter((k) => k.length > 0);
    if (points.length === 0) return 0;
    await this.ensureReady();
    const admin = this.client.getDatabaseAdminClient?.();
    const database = this.db.formattedName_;
    if (!admin || !database) {
      throw new Error('AddSplitPoints is unavailable on this client/endpoint');
    }
    // One SplitPoints entry per boundary — the server rejects multiple keys
    // in one entry ("has N keys in request while allowed are 1"; verified
    // live 2026-08-14 despite the proto's `repeated Key keys`). Split-point
    // processing is quota'd PER MINUTE, scaled to instance size (a 100-PU
    // instance allows 1/min). On quota: shrink to single-point requests,
    // then pace by the minute window, bounded by a deadline — partial
    // pre-splitting is still a win, and the caller treats this as advisory.
    const deadline =
      Date.now() + Math.max(0, Number(process.env.SPANNERCG_SPLIT_MAX_WAIT_MS ?? 360_000));
    const isSplitQuota = (e: unknown): boolean =>
      (e as { code?: number }).code === 8 && /split point/i.test((e as Error).message ?? '');
    let added = 0;
    let queue = points;
    let batch = Math.min(queue.length, 100);
    while (queue.length > 0) {
      const chunk = queue.slice(0, batch);
      try {
        await admin.addSplitPoints({
          database,
          splitPoints: chunk.map((parts) => ({
            table,
            keys: [{ keyParts: { values: parts.map((v) => ({ stringValue: v })) } }],
          })),
        });
        added += chunk.length;
        queue = queue.slice(chunk.length);
        batch = Math.min(queue.length, 100);
      } catch (e) {
        this.onRpcError(e);
        if (!isSplitQuota(e) || Date.now() >= deadline) {
          if (added > 0) return added; // partial pre-split still helps
          throw e;
        }
        if (batch > 1) {
          batch = 1; // quota counts points, not requests — shrink first
        } else {
          await new Promise((r) => setTimeout(r, 61_000)); // next minute window
        }
      }
    }
    return added;
  }

  async close(): Promise<void> {
    await this.db.close();
    this.client.close();
  }

  /** Per-RPC deadline (ms). Without one, a wedged gRPC stream waits FOREVER —
   *  measured: two runaway graph-query legs parked an explore for 45+ minutes
   *  at 0% CPU, and a dropped idle channel turned the same hang into a silent
   *  process exit. Every read goes through here, so every read is bounded. */
  private static readonly RPC_TIMEOUT_MS = Number(process.env.SPANNERCG_SPANNER_RPC_TIMEOUT_MS ?? 120_000);

  private static readonly isTransient = isRetryableSpannerError;

  /** Parse a positive-integer env knob. Number()/Math.max silently turn a
   *  typo ('six', '6x') into NaN, and Array.from({length: NaN}) spawns ZERO
   *  workers — for a concurrency knob that means the loop it gates silently
   *  never runs (adversarial review: a no-op deleteFiles followed by a
   *  fingerprint-overwriting push orphans stale rows permanently). */
  private static envConcurrency(name: string, def: number, max = 32): number {
    const raw = process.env[name];
    if (raw === undefined || raw === '') return def;
    const n = Number(raw);
    if (!Number.isFinite(n)) return def;
    return Math.min(max, Math.max(1, Math.trunc(n)));
  }

  private async q<T>(sql: string, params?: Record<string, unknown>): Promise<T[]> {
    try {
      await this.ensureReady();
      const [rows] = await withOmniHealthWatch(this.profile, () =>
        this.db.run({
          sql,
          params,
          json: true,
          gaxOptions: { timeout: SpannerStore.RPC_TIMEOUT_MS },
        })
      );
      return rows as T[];
    } catch (err) {
      this.onRpcError(err);
      throw SpannerStore.asBackendError(err);
    }
  }

  /** Streaming counterpart of q(): rows are delivered to `onBatch` in bounded
   *  batches AS THEY ARRIVE from Spanner instead of buffering the whole result
   *  set. Peak memory is one batch regardless of result size — the
   *  volume-heavy hydrate reads (a mega-repo pull can be hundreds of thousands
   *  of rows) ride this so they never hold the full result as JS objects,
   *  which was both the hydrate RSS spike and a giant GC-pressure source.
   *  Returns per-read stats for the [hydrate-timing] instrumentation:
   *  row count, time to first row (network+server), and cumulative time spent
   *  inside onBatch (client-side processing). */
  private async streamQ<T>(
    sql: string,
    params: Record<string, unknown> | undefined,
    onBatch: (rows: T[]) => void,
    batchSize = 2000,
    timeoutMs = SpannerStore.RPC_TIMEOUT_MS,
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    try {
      await this.ensureReady();
    } catch (err) {
      this.onRpcError(err);
      throw SpannerStore.asBackendError(err);
    }
    return new Promise((resolve, reject) => {
      const t0 = Date.now();
      let firstRowMs = -1;
      let procMs = 0;
      let count = 0;
      let failed = false;
      let batch: T[] = [];
      const stream = this.db.runStream({
        sql,
        params,
        json: true,
        gaxOptions: { timeout: timeoutMs },
      });
      const flush = (): boolean => {
        if (batch.length === 0) return true;
        const p0 = Date.now();
        try {
          onBatch(batch);
        } catch (err) {
          failed = true;
          stream.destroy();
          reject(err);
          return false;
        }
        procMs += Date.now() - p0;
        batch = [];
        return true;
      };
      stream.on('data', (row: T) => {
        if (failed) return;
        if (firstRowMs < 0) firstRowMs = Date.now() - t0;
        count++;
        batch.push(row);
        if (batch.length >= batchSize) flush();
      });
      stream.on('error', (err: Error) => {
        if (failed) return;
        failed = true;
        this.onRpcError(err);
        reject(SpannerStore.asBackendError(err));
      });
      stream.on('end', () => {
        if (failed) return;
        if (!flush()) return;
        resolve({ rows: count, firstRowMs: firstRowMs < 0 ? 0 : firstRowMs, procMs });
      });
    });
  }

  /** Stream node rows matching any of `names` (the hydrate candidates read —
   *  the single biggest pull at mega scale). Batches arrive converted. */
  streamNodesByNames(
    names: string[],
    onBatch: (nodes: Node[]) => void,
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    if (names.length === 0) return Promise.resolve({ rows: 0, firstRowMs: 0, procMs: 0 });
    return this.streamQ<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE name IN UNNEST(@names)`,
      { names: [...new Set(names)] },
      (rows) => onBatch(rows.map(rowToNode)),
    );
  }

  /** Stream all node rows of the given files (hydrate oldNodes read). */
  streamNodesByFilePaths(
    paths: string[],
    onBatch: (nodes: Node[]) => void,
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    if (paths.length === 0) return Promise.resolve({ rows: 0, firstRowMs: 0, procMs: 0 });
    return this.streamQ<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE file_path IN UNNEST(@paths)`,
      { paths },
      (rows) => onBatch(rows.map(rowToNode)),
    );
  }

  /** Stream node rows by id (hydrate incomingSrc / retryFrom / implNodes). */
  streamNodesByIds(
    ids: string[],
    onBatch: (nodes: Node[]) => void,
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    if (ids.length === 0) return Promise.resolve({ rows: 0, firstRowMs: 0, procMs: 0 });
    return this.streamQ<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE id IN UNNEST(@ids)`,
      { ids: [...new Set(ids)] },
      (rows) => onBatch(rows.map(rowToNode)),
    );
  }

  /** Stream scip-verified override edges sourced from the given node ids (the
   *  hydrate's final, delta-scoped overrides pull). */
  streamVerifiedOverridesBySourceIds(
    ids: string[],
    onBatch: (edges: Edge[]) => void,
  ): Promise<{ rows: number; firstRowMs: number; procMs: number }> {
    if (ids.length === 0) return Promise.resolve({ rows: 0, firstRowMs: 0, procMs: 0 });
    return this.streamQ<SpannerEdgeRow>(
      `SELECT ${EDGE_COLS} FROM edges
       WHERE id IN UNNEST(@ids) AND kind = 'overrides' AND provenance = 'scip'`,
      { ids: [...new Set(ids)] },
      (rows) => onBatch(rows.map(rowToEdge)),
    );
  }

  /** Wrap a client/gRPC failure in the typed error the MCP layer classifies
   *  as success-shaped guidance. Non-Error throwables pass through stringified. */
  private static asBackendError(err: unknown): SpannerBackendError {
    if (err instanceof SpannerBackendError) return err;
    const code = (err as { code?: number }).code;
    const msg = err instanceof Error ? err.message : String(err);
    const wrapped = new SpannerBackendError(msg, typeof code === 'number' ? code : undefined);
    const omniHealthCode = (err as { omniHealthCode?: string })?.omniHealthCode;
    if (omniHealthCode !== undefined) {
      Object.assign(wrapped, { omniHealthCode });
    }
    return wrapped;
  }

  // --- node lookups ---

  async getNodeById(id: string): Promise<Node | null> {
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE id = @id`,
      { id }
    );
    return rows[0] ? rowToNode(rows[0]) : null;
  }

  async getNodesByIds(ids: readonly string[]): Promise<Map<string, Node>> {
    const out = new Map<string, Node>();
    if (ids.length === 0) return out;
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE id IN UNNEST(@ids)`,
      { ids: [...new Set(ids)] }
    );
    const byId = new Map<string, Node>();
    for (const row of rows) byId.set(row.id, rowToNode(row));
    // Requested-ids iteration order — the cross-layer contract (see the
    // local QueryBuilder.getNodesByIds); UNNEST returns PK order, which
    // differs from SQLite's row order and from the batching memo's.
    for (const id of ids) {
      if (out.has(id)) continue;
      const n = byId.get(id);
      if (n) out.set(id, n);
    }
    return out;
  }

  /** All node ids — the memory mirror's bulk-load key set (§7). */
  async getAllNodeIds(): Promise<string[]> {
    const rows = await this.q<{ id: string }>('SELECT id FROM nodes');
    return rows.map((r) => r.id);
  }

  async getNodesByFile(filePath: string): Promise<Node[]> {
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE file_path = @p ORDER BY start_line`,
      { p: filePath }
    );
    return rows.map(rowToNode);
  }

  async getNodesByKind(kind: NodeKind): Promise<Node[]> {
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE kind = @k`,
      { k: kind }
    );
    return rows.map(rowToNode);
  }

  async getNodesByName(name: string): Promise<Node[]> {
    const shim = await this.shimQB();
    if (shim) return shim.qb.getNodesByName(name);
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE name = @n`,
      { n: name }
    );
    return rows.map(rowToNode);
  }

  /** Many exact names in ONE query, grouped by name — the batched form of
   *  repeated `getNodesByName` (the per-token symbol resolution pattern). */
  async getNodesByNames(names: string[]): Promise<Map<string, Node[]>> {
    const shim = await this.shimQB();
    if (shim) return new Map(names.map((n) => [n, shim.qb.getNodesByName(n)]));
    const out = new Map<string, Node[]>();
    for (const n of names) out.set(n, []);
    if (names.length === 0) return out;
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE name IN UNNEST(@names)`,
      { names: [...new Set(names)] }
    );
    for (const row of rows) out.get(row.name)?.push(rowToNode(row));
    return out;
  }

  /** Many lowercased names in ONE query, grouped by lowercased name. */
  async getNodesByLowerNames(lowerNames: string[]): Promise<Map<string, Node[]>> {
    const shim = await this.shimQB();
    if (shim) return new Map(lowerNames.map((n) => [n, shim.qb.getNodesByLowerName(n)]));
    const out = new Map<string, Node[]>();
    for (const n of lowerNames) out.set(n, []);
    if (lowerNames.length === 0) return out;
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE name_lower IN UNNEST(@names)`,
      { names: [...new Set(lowerNames)] }
    );
    for (const row of rows) out.get(row.name.toLowerCase())?.push(rowToNode(row));
    return out;
  }

  async getNodesByNamePrefix(prefix: string, limit = 20): Promise<Node[]> {
    const shim = await this.shimQB();
    if (shim) return shim.qb.getNodesByNamePrefix(prefix, limit);
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE STARTS_WITH(name, @p) ORDER BY name LIMIT ${intLit(limit)}`,
      { p: prefix }
    );
    return rows.map(rowToNode);
  }

  async getNodesByLowerName(lowerName: string): Promise<Node[]> {
    const shim = await this.shimQB();
    if (shim) return shim.qb.getNodesByLowerName(lowerName);
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE name_lower = @n`,
      { n: lowerName }
    );
    return rows.map(rowToNode);
  }

  async getNodesByQualifiedNameExact(qualifiedName: string): Promise<Node[]> {
    const shim = await this.shimQB();
    if (shim) return shim.qb.getNodesByQualifiedNameExact(qualifiedName);
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE qualified_name = @q`,
      { q: qualifiedName }
    );
    return rows.map(rowToNode);
  }

  // --- edge lookups ---

  async getOutgoingEdges(sourceId: string, kinds?: EdgeKind[], provenance?: string): Promise<Edge[]> {
    let sql = `SELECT ${EDGE_COLS} FROM edges WHERE id = @src`;
    const params: Record<string, unknown> = { src: sourceId };
    if (kinds && kinds.length > 0) {
      sql += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    if (provenance) {
      sql += ' AND provenance = @prov';
      params.prov = provenance;
    }
    sql += ' ORDER BY kind, target, line_key, col_key';
    const rows = await this.q<SpannerEdgeRow>(sql, params);
    return rows.map(rowToEdge);
  }

  async getIncomingEdges(targetId: string, kinds?: EdgeKind[]): Promise<Edge[]> {
    let sql = `SELECT ${EDGE_COLS} FROM edges WHERE target = @tgt`;
    const params: Record<string, unknown> = { tgt: targetId };
    if (kinds && kinds.length > 0) {
      sql += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    sql += ' ORDER BY kind, id, line_key, col_key';
    const rows = await this.q<SpannerEdgeRow>(sql, params);
    return rows.map(rowToEdge);
  }

  async getEdgesForNodes(
    nodeIds: readonly string[],
    direction: 'outgoing' | 'incoming' | 'both',
    kinds?: EdgeKind[]
  ): Promise<Edge[]> {
    if (nodeIds.length === 0) return [];
    const params: Record<string, unknown> = { ids: [...nodeIds] };
    let kindFilter = '';
    if (kinds && kinds.length > 0) {
      kindFilter = ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }

    const out: Edge[] = [];
    if (direction === 'outgoing' || direction === 'both') {
      const rows = await this.q<SpannerEdgeRow>(
        `SELECT ${EDGE_COLS} FROM edges WHERE id IN UNNEST(@ids)${kindFilter} ` +
          'ORDER BY id, kind, target, line_key, col_key',
        params
      );
      for (const row of rows) out.push(rowToEdge(row));
    }
    if (direction === 'incoming' || direction === 'both') {
      const rows = await this.q<SpannerEdgeRow>(
        `SELECT ${EDGE_COLS} FROM edges WHERE target IN UNNEST(@ids)${kindFilter} ` +
          'ORDER BY target, kind, id, line_key, col_key',
        params
      );
      for (const row of rows) out.push(rowToEdge(row));
    }
    return out;
  }

  /**
   * A frontier's edges AND the node record of every neighbour those edges
   * reach, in ONE query per direction.
   *
   * BFS is inherently level-sequential, but each level was costing TWO
   * sequential round trips — fetch the adjacency, wait, then fetch the
   * neighbour nodes the adjacency just revealed. The second hop only exists
   * because the client learns the neighbour ids from the first; joining
   * `edges` to `nodes` server-side removes the dependency and halves the
   * round trips on the critical path. Row order matches `getEdgesForNodes`
   * exactly, so the traverser's kind-first "first edge per node wins"
   * contract is preserved.
   */
  async getEdgesAndNeighbors(
    nodeIds: readonly string[],
    direction: 'outgoing' | 'incoming' | 'both',
    kinds?: EdgeKind[]
  ): Promise<{ edges: Edge[]; nodes: Map<string, Node> }> {
    const edges: Edge[] = [];
    const nodes = new Map<string, Node>();
    if (nodeIds.length === 0) return { edges, nodes };
    const params: Record<string, unknown> = { ids: [...nodeIds] };
    let kindFilter = '';
    if (kinds && kinds.length > 0) {
      kindFilter = ' AND e.kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    // `nodes` and `edges` share column names (`id`, `kind`), so the node side
    // is aliased under an `n_` prefix and un-prefixed before mapping — an
    // unaliased join would silently let one table's `kind` overwrite the
    // other's in the row object.
    const nodeColNames = NODE_COLS.split(',').map((c) => c.trim());
    const nodeCols = nodeColNames.map((c) => `n.${c} AS n_${c}`).join(', ');
    const edgeCols = EDGE_COLS.split(',')
      .map((c) => {
        const t = c.trim();
        return t.startsWith('id ') ? 'e.id AS source' : `e.${t}`; // parent key `id` IS the source
      })
      .join(', ');
    const stripPrefix = (row: Record<string, unknown>): SpannerNodeRow => {
      const out: Record<string, unknown> = {};
      for (const c of nodeColNames) out[c] = row[`n_${c}`];
      return out as unknown as SpannerNodeRow;
    };

    const leg = (dir: 'outgoing' | 'incoming') => {
      const [anchor, join, order] =
        dir === 'outgoing'
          ? ['e.id', 'e.target', 'e.id, e.kind, e.target, e.line_key, e.col_key']
          : ['e.target', 'e.id', 'e.target, e.kind, e.id, e.line_key, e.col_key'];
      // LEFT JOIN: an edge whose endpoint has no node row (a dangling target
      // left by a deletion) must still be returned — `getEdgesForNodes`
      // returns it, and the traverser relies on seeing the edge even when it
      // cannot follow it. An inner join would silently drop those.
      return this.q<Record<string, unknown>>(
        `SELECT ${edgeCols}, ${nodeCols} FROM edges e LEFT JOIN nodes n ON n.id = ${join} ` +
          `WHERE ${anchor} IN UNNEST(@ids)${kindFilter} ORDER BY ${order}`,
        params
      );
    };

    const legs =
      direction === 'both'
        ? await Promise.all([leg('outgoing'), leg('incoming')])
        : [await leg(direction)];
    for (const rows of legs) {
      for (const row of rows) {
        edges.push(rowToEdge(row as unknown as SpannerEdgeRow));
        if (row.n_id == null) continue; // dangling endpoint — edge kept, node absent
        const n = rowToNode(stripPrefix(row));
        if (!nodes.has(n.id)) nodes.set(n.id, n);
      }
    }
    return { edges, nodes };
  }

  async findEdgesBetweenNodes(nodeIds: string[], kinds?: EdgeKind[]): Promise<Edge[]> {
    if (nodeIds.length === 0) return [];
    let sql =
      `SELECT ${EDGE_COLS} FROM edges ` +
      'WHERE id IN UNNEST(@ids) AND target IN UNNEST(@ids)';
    const params: Record<string, unknown> = { ids: nodeIds };
    if (kinds && kinds.length > 0) {
      sql += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    sql += ' ORDER BY id, kind, target, line_key, col_key';
    const rows = await this.q<SpannerEdgeRow>(sql, params);
    return rows.map(rowToEdge);
  }

  // --- search (phase 4: SEARCH/SCORE port of the SQLite FTS pipeline) ---

  /**
   * Full port of QueryBuilder.searchNodes: parse field filters → full-text
   * stage → LIKE fallback → fuzzy (edit-distance) fallback → exact-name
   * supplement → multi-signal rescoring → hard path:/name: filters. The
   * scoring helpers (kindBonus / scorePathRelevance / nameMatchBonus) are
   * the same modules SQLite uses, so ranking behavior stays aligned; only
   * the raw relevance stage differs (Spanner SEARCH()/SCORE() over the
   * tokenlist columns instead of FTS5 bm25 — both tokenize camelCase names
   * as single lowercased tokens, validated in the phase-2 spike).
   */
  async searchNodes(query: string, options: SearchOptions = {}): Promise<SearchResult[]> {
    const shim = await this.shimQB();
    if (shim) return shim.qb.searchNodes(query, options);
    const { limit = 100, offset = 0 } = options;

    const parsed = parseQuery(query);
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

    // Exact-name supplement: relevance ranking can bury short exact-match
    // names under compound names; make sure they are always candidates. ONE
    // query for every term (was one per term).
    if (results.length > 0 && query) {
      const existingIds = new Set(results.map((r) => r.node.id));
      const maxScore = Math.max(...results.map((r) => r.score));
      const terms = query.split(/\s+/).filter((t) => t.length >= 2);
      if (terms.length > 0) {
        const sp: Record<string, unknown> = { names: terms.map((t) => t.toLowerCase()) };
        let sql = `SELECT ${NODE_COLS} FROM nodes WHERE name_lower IN UNNEST(@names)`;
        if (kinds && kinds.length > 0) {
          sql += ' AND kind IN UNNEST(@kinds)';
          sp.kinds = kinds;
        }
        if (languages && languages.length > 0) {
          sql += ' AND language IN UNNEST(@langs)';
          sp.langs = languages;
        }
        const rows = await this.q<SpannerNodeRow>(sql, sp);
        const perTerm = new Map<string, SpannerNodeRow[]>();
        for (const t of terms) perTerm.set(t.toLowerCase(), []);
        for (const row of rows) perTerm.get(row.name.toLowerCase())?.push(row);
        for (const term of terms) {
          for (const row of (perTerm.get(term.toLowerCase()) ?? []).slice(0, 20)) {
            if (!existingIds.has(row.id)) {
              results.push({ node: rowToNode(row), score: maxScore });
              existingIds.add(row.id);
            }
          }
        }
      }
    }

    // Multi-signal rescoring — identical code and helpers to SQLite.
    if (results.length > 0 && (text || query)) {
      const scoringQuery = text || query;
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

  /**
   * The Spanner full-text stage. Weighted per-tokenlist SCORE sum replaces
   * FTS5's `bm25(nodes_fts, 0, 20, 5, 1, 2)` — Spanner scores each
   * tokenlist independently, so the column weights are explicit:
   * name*20 + qualified_name*5 + signature*2 + docstring*1.
   *
   * Prefix semantics: FTS5 ran `"term"*` against every column; here the
   * n-gram SEARCH_SUBSTRING leg covers the NAME column (weight-20, the one
   * that decides rankings) and the fulltext legs cover whole-token matches
   * everywhere. Substring-only hits score 0 from SCORE() and rank after
   * token matches — then the shared rescoring pass (nameMatchBonus etc.)
   * differentiates them, same as the SQLite pipeline.
   */
  private async searchNodesFullText(
    query: string,
    options: SearchOptions
  ): Promise<SearchResult[]> {
    const { kinds, languages, limit = 100, offset = 0 } = options;

    // Same sanitization as the FTS5 path (#173: `::` splits qualifiers),
    // plus rquery-reserved characters, since terms are joined into one
    // rquery string.
    const terms = query
      .replace(/::/g, ' ')
      .replace(/['"*():^|&-]/g, ' ')
      .split(/\s+/)
      .filter((t) => t.length > 0)
      .filter((t) => !/^(AND|OR|NOT|NEAR)$/i.test(t));
    if (terms.length === 0) return [];
    const rquery = terms.join(' OR ');

    const ftsLimit = Math.max(limit * 5, 100);
    const params: Record<string, unknown> = { rq: rquery, sub: query };
    let filter = '';
    if (kinds && kinds.length > 0) {
      filter += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    if (languages && languages.length > 0) {
      filter += ' AND language IN UNNEST(@langs)';
      params.langs = languages;
    }

    try {
      const rows = await this.q<SpannerNodeRow & { score: number }>(
        `SELECT ${NODE_COLS},
          (SCORE(name_tokens, @rq) * 20 + SCORE(qname_tokens, @rq) * 5 +
           SCORE(sig_tokens, @rq) * 2 + SCORE(doc_tokens, @rq)) AS score
         FROM nodes
         WHERE (SEARCH(name_tokens, @rq) OR SEARCH(qname_tokens, @rq)
            OR SEARCH(doc_tokens, @rq) OR SEARCH(sig_tokens, @rq)
            OR SEARCH_SUBSTRING(name_prefix_tokens, @sub))${filter}
         ORDER BY score DESC LIMIT ${intLit(ftsLimit)} OFFSET ${intLit(offset)}`,
        params
      );
      return rows.map((row) => ({ node: rowToNode(row), score: row.score }));
    } catch {
      // rquery syntax edge — same contract as the FTS5 path: fall through
      // to the LIKE stage.
      return [];
    }
  }

  /**
   * Run MANY full-text searches in ONE round trip, keeping per-term
   * attribution (a UNION ALL of per-term SELECTs, each tagging its rows with
   * the term). Semantics per term are identical to `searchNodesFullText`;
   * this only removes the per-term RPC. Terms are validated to a safe token
   * shape before inlining (they are already sanitized query fragments).
   */
  async searchNodesMulti(
    queries: string[],
    options: SearchOptions = {}
  ): Promise<Map<string, SearchResult[]>> {
    const shim = await this.shimQB();
    if (shim) return new Map(queries.map((qy) => [qy, shim.qb.searchNodes(qy, options)]));
    const out = new Map<string, SearchResult[]>();
    for (const qy of queries) out.set(qy, []);
    const safe = queries.filter((qy) => /^[A-Za-z0-9_$.:\/ -]{1,120}$/.test(qy));
    if (safe.length === 0) return out;

    // ONE full-text query for EVERY term.
    //
    // `SEARCH()`'s rquery argument must be a literal or query parameter — it
    // can NOT be a correlated column, so `UNNEST(@terms)` joins are
    // impossible. What works: OR the terms into a single rquery for the
    // WHERE, and recover per-term attribution with one SCORE() expression
    // per term in the SELECT (each takes its own parameter). Substring
    // (prefix) matching needs its own per-term leg, so those are OR'd in
    // too. Measured on the 100-PU dev instance, 16 terms: 561ms for this
    // one query vs 1,152ms for 16 parallel singles — and it removes 15 RPCs.
    // Set SPANNERCG_SEARCH_UNION=0 to fall back to independent queries.
    if (process.env.SPANNERCG_SEARCH_UNION === '0') {
      const lists = await Promise.all(
        safe.map((qy) => this.searchNodes(qy, options).catch(() => [] as SearchResult[]))
      );
      safe.forEach((qy, i) => out.set(qy, lists[i]!));
      return out;
    }

    const { kinds, languages, limit = 100 } = options;
    const perTerm = Math.max(limit * 5, 100);
    const sanitize = (qy: string) =>
      qy
        .replace(/::/g, ' ')
        .replace(/['"*():^|&-]/g, ' ')
        .split(/\s+/)
        .filter((t) => t.length > 0 && !/^(AND|OR|NOT|NEAR)$/i.test(t))
        .join(' OR ');

    const params: Record<string, unknown> = {};
    const rqs: string[] = [];
    safe.forEach((qy, i) => {
      const rq = sanitize(qy);
      rqs.push(rq);
      params[`rq${i}`] = rq;
      params[`sub${i}`] = qy;
    });
    params.rqAll = rqs.filter(Boolean).join(' OR ');
    let filter = '';
    if (kinds && kinds.length > 0) {
      filter += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    if (languages && languages.length > 0) {
      filter += ' AND language IN UNNEST(@langs)';
      params.langs = languages;
    }
    const scoreCols = safe
      .map(
        (_, i) =>
          `(SCORE(name_tokens, @rq${i}) * 20 + SCORE(qname_tokens, @rq${i}) * 5 +` +
          ` SCORE(sig_tokens, @rq${i}) * 2 + SCORE(doc_tokens, @rq${i})) AS s${i}`
      )
      .join(',\n         ');
    const subLegs = safe.map((_, i) => `SEARCH_SUBSTRING(name_prefix_tokens, @sub${i})`).join(' OR ');
    // Global cap. Rows are ordered by their BEST per-term score so the cap
    // keeps what any term would have ranked highest; terms left empty by the
    // cap are re-run individually below, so this trades a little redundancy
    // for a much smaller result transfer (each row carries N score columns).
    const globalLimit = Math.min(Math.max(perTerm, 200) * 2, 1200);
    const bestScore = safe.length === 1 ? 's0' : `GREATEST(${safe.map((_, i) => `s${i}`).join(', ')})`;

    try {
      // SCORE() needs query-optimizer v6+; a query this shape otherwise
      // falls back to an older optimizer and fails.
      const rows = await this.q<SpannerNodeRow & Record<string, number>>(
        `@{optimizer_version=6}
         SELECT ${NODE_COLS},
         ${scoreCols}
         FROM nodes
         WHERE (SEARCH(name_tokens, @rqAll) OR SEARCH(qname_tokens, @rqAll)
            OR SEARCH(doc_tokens, @rqAll) OR SEARCH(sig_tokens, @rqAll)
            OR ${subLegs})${filter}
         ORDER BY ${bestScore} DESC
         LIMIT ${intLit(globalLimit)}`,
        params
      );
      // Per-term extraction reproducing each single query's result set: a row
      // belongs to term i when its full-text score is non-zero OR its name
      // contains the term (what SEARCH_SUBSTRING matched on). Ordering and
      // the per-term LIMIT are then applied exactly as the single query did.
      safe.forEach((qy, i) => {
        const needle = qy.toLowerCase();
        const hits: SearchResult[] = [];
        for (const row of rows) {
          const score = Number(row[`s${i}`] ?? 0);
          const substringHit = row.name.toLowerCase().includes(needle);
          if (score <= 0 && !substringHit) continue;
          hits.push({ node: rowToNode(row), score });
        }
        hits.sort((a, b) => b.score - a.score);
        out.set(qy, hits.slice(0, perTerm));
      });
    } catch {
      // Any shape/optimizer edge — fall back to independent queries.
      const lists = await Promise.all(
        safe.map((qy) => this.searchNodes(qy, options).catch(() => [] as SearchResult[]))
      );
      safe.forEach((qy, i) => out.set(qy, lists[i]!));
      return out;
    }

    // Exact-name supplement for EVERY term in one query (each single query
    // ran its own), then the shared rescoring pass per term.
    const supplementNames = safe.map((qy) => qy.toLowerCase());
    let supplement: Map<string, SpannerNodeRow[]> = new Map();
    try {
      const sp: Record<string, unknown> = { names: supplementNames };
      let sql = `SELECT ${NODE_COLS} FROM nodes WHERE name_lower IN UNNEST(@names)`;
      if (kinds && kinds.length > 0) {
        sql += ' AND kind IN UNNEST(@kinds)';
        sp.kinds = kinds;
      }
      if (languages && languages.length > 0) {
        sql += ' AND language IN UNNEST(@langs)';
        sp.langs = languages;
      }
      const rows = await this.q<SpannerNodeRow>(sql, sp);
      supplement = new Map();
      for (const n of supplementNames) supplement.set(n, []);
      for (const row of rows) supplement.get(row.name.toLowerCase())?.push(row);
    } catch {
      supplement = new Map();
    }

    for (const qy of safe) {
      let results = out.get(qy) ?? [];
      const supp = supplement.get(qy.toLowerCase()) ?? [];
      if (results.length > 0 && supp.length > 0) {
        const existing = new Set(results.map((r) => r.node.id));
        const maxScore = Math.max(...results.map((r) => r.score));
        for (const row of supp.slice(0, 20)) {
          if (existing.has(row.id)) continue;
          existing.add(row.id);
          results.push({ node: rowToNode(row), score: maxScore });
        }
      }
      if (results.length > 0) {
        results = results.map((r) => ({
          ...r,
          score:
            r.score +
            kindBonus(r.node.kind) +
            scorePathRelevance(r.node.filePath, qy, this.projectNameTokens) +
            nameMatchBonus(r.node.name, qy),
        }));
        results.sort((a, b) => b.score - a.score);
        if (results.length > limit) results = results.slice(0, limit);
      }
      out.set(qy, results);
    }

    // Terms with nothing yet fall back to the full single-term pipeline
    // (LIKE, then fuzzy) — rare, and only for those terms.
    const empties = safe.filter((qy) => (out.get(qy) ?? []).length === 0);
    if (empties.length > 0) {
      const lists = await Promise.all(
        empties.map((qy) => this.searchNodes(qy, options).catch(() => [] as SearchResult[]))
      );
      empties.forEach((qy, i) => out.set(qy, lists[i]!));
    }
    return out;
  }

  /** Filters-only path (`kind:function` with no text). */
  private async searchAllByFilters(options: {
    kinds?: NodeKind[];
    languages?: Language[];
    limit: number;
  }): Promise<SearchResult[]> {
    const { kinds, languages, limit } = options;
    const params: Record<string, unknown> = {};
    let sql = `SELECT ${NODE_COLS} FROM nodes WHERE 1=1`;
    if (kinds && kinds.length > 0) {
      sql += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    if (languages && languages.length > 0) {
      sql += ' AND language IN UNNEST(@langs)';
      params.langs = languages;
    }
    sql += ` ORDER BY name LIMIT ${intLit(limit)}`;
    const rows = await this.q<SpannerNodeRow>(sql, params);
    return rows.map((row) => ({ node: rowToNode(row), score: 1 }));
  }

  /**
   * LIKE fallback, matched through LOWER()/name_lower to replicate SQLite
   * LIKE's ASCII case-insensitivity (GoogleSQL LIKE is case-sensitive).
   */
  private async searchNodesLike(query: string, options: SearchOptions): Promise<SearchResult[]> {
    const { kinds, languages, limit = 100, offset = 0 } = options;
    const lowered = query.toLowerCase();
    const params: Record<string, unknown> = {
      exact: lowered,
      startsWith: `${lowered}%`,
      contains: `%${lowered}%`,
    };
    let sql = `
      SELECT ${NODE_COLS},
        CASE
          WHEN name_lower = @exact THEN 1.0
          WHEN name_lower LIKE @startsWith THEN 0.9
          WHEN name_lower LIKE @contains THEN 0.8
          WHEN LOWER(qualified_name) LIKE @contains THEN 0.7
          ELSE 0.5
        END AS score
      FROM nodes
      WHERE (name_lower LIKE @contains OR LOWER(qualified_name) LIKE @contains)`;
    if (kinds && kinds.length > 0) {
      sql += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    if (languages && languages.length > 0) {
      sql += ' AND language IN UNNEST(@langs)';
      params.langs = languages;
    }
    sql += ` ORDER BY score DESC, LENGTH(name) ASC LIMIT ${intLit(limit)} OFFSET ${intLit(offset)}`;
    const rows = await this.q<SpannerNodeRow & { score: number }>(sql, params);
    return rows.map((row) => ({ node: rowToNode(row), score: row.score }));
  }

  /** Fuzzy fallback: bounded edit distance over the distinct name set. */
  private async searchNodesFuzzy(
    text: string,
    options: { kinds?: NodeKind[]; languages?: Language[]; limit: number }
  ): Promise<SearchResult[]> {
    const { kinds, languages, limit } = options;
    const lowered = text.toLowerCase();
    const maxDist = lowered.length <= 4 ? 1 : 2;

    if (this.namesCache === null) {
      if (!this.namesCacheInFlight) {
        this.namesCacheInFlight = this.q<{ name: string }>('SELECT DISTINCT name FROM nodes')
          .then((rows) => {
            const names = rows.map((r) => r.name);
            this.namesCache = names;
            this.namesCacheInFlight = null;
            return names;
          });
      }
      await this.namesCacheInFlight;
    }
    const allNames = this.namesCache ?? [];
    const candidates: Array<{ name: string; dist: number }> = [];
    for (const name of allNames) {
      const dist = boundedEditDistance(name.toLowerCase(), lowered, maxDist);
      if (dist <= maxDist) candidates.push({ name, dist });
    }
    candidates.sort((a, b) => a.dist - b.dist);
    const capped = candidates.slice(0, Math.max(limit * 2, 50));

    const results: SearchResult[] = [];
    const seen = new Set<string>();
    for (const c of capped) {
      if (results.length >= limit) break;
      const params: Record<string, unknown> = { n: c.name };
      let sql = `SELECT ${NODE_COLS} FROM nodes WHERE name = @n`;
      if (kinds && kinds.length > 0) {
        sql += ' AND kind IN UNNEST(@kinds)';
        params.kinds = kinds;
      }
      if (languages && languages.length > 0) {
        sql += ' AND language IN UNNEST(@langs)';
        params.langs = languages;
      }
      sql += ' LIMIT 5';
      const rows = await this.q<SpannerNodeRow>(sql, params);
      for (const row of rows) {
        if (seen.has(row.id)) continue;
        seen.add(row.id);
        results.push({ node: rowToNode(row), score: 1 / (1 + c.dist) });
        if (results.length >= limit) break;
      }
    }
    return results;
  }

  async findNodesByExactName(names: string[], options: SearchOptions = {}): Promise<SearchResult[]> {
    const shim = await this.shimQB();
    if (shim) return shim.qb.findNodesByExactName(names, options);
    if (names.length === 0) return [];
    const { kinds, languages, limit = 50 } = options;
    const lowered = names.map((n) => n.toLowerCase());

    // ONE query for pass 1 (name -> files) and ONE for pass 2 (name -> nodes),
    // instead of two per name. Same co-location boost, same per-name limits.
    const kindFilter = kinds && kinds.length > 0 ? ' AND kind IN UNNEST(@kinds)' : '';
    const langFilter = languages && languages.length > 0 ? ' AND language IN UNNEST(@langs)' : '';
    const params: Record<string, unknown> = { names: [...new Set(lowered)] };
    if (kinds && kinds.length > 0) params.kinds = kinds;
    if (languages && languages.length > 0) params.langs = languages;

    const fileRows = await this.q<{ name_lower: string; file_path: string }>(
      `SELECT DISTINCT name_lower, file_path FROM nodes
       WHERE name_lower IN UNNEST(@names)${kindFilter}`,
      params
    );
    const nameToFiles = new Map<string, Set<string>>();
    for (const n of lowered) nameToFiles.set(n, new Set());
    for (const r of fileRows) nameToFiles.get(r.name_lower)?.add(r.file_path);
    const distinctiveFiles = new Set<string>();
    for (const [, files] of nameToFiles) {
      if (files.size > 0 && files.size < 10) for (const f of files) distinctiveFiles.add(f);
    }

    const nodeRows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes
       WHERE name_lower IN UNNEST(@names)${kindFilter}${langFilter}`,
      params
    );
    const byName = new Map<string, Node[]>();
    for (const n of lowered) byName.set(n, []);
    for (const row of nodeRows) byName.get(row.name.toLowerCase())?.push(rowToNode(row));

    const perNameLimit = Math.max(8, Math.ceil(limit / names.length));
    const allResults: SearchResult[] = [];
    const seenIds = new Set<string>();
    for (const name of names) {
      const nameResults: SearchResult[] = [];
      for (const node of (byName.get(name.toLowerCase()) ?? []).slice(0, Math.max(perNameLimit * 3, 50))) {
        if (seenIds.has(node.id)) continue;
        nameResults.push({ node, score: 1.0 + (distinctiveFiles.has(node.filePath) ? 20 : 0) });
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

  /**
   * Many substring lookups in ONE round trip (per-term attribution kept via
   * a parenthesized UNION ALL of per-term legs) — the batched form of the
   * camel-infix / compound-term scans, which issue two lookups per query
   * token.
   */
  async findNodesByNameSubstringMulti(
    substrings: string[],
    options: SearchOptions & { excludePrefix?: boolean } = {}
  ): Promise<Map<string, SearchResult[]>> {
    const shimM = await this.shimQB();
    if (shimM) return new Map(substrings.map((sub) => [sub, shimM.qb.findNodesByNameSubstring(sub, options)]));
    const out = new Map<string, SearchResult[]>();
    for (const sub of substrings) out.set(sub, []);
    const safe = substrings.filter((x) => /^[A-Za-z0-9_$]{1,80}$/.test(x));
    if (safe.length === 0) return out;
    const { kinds, languages, limit = 30, excludePrefix } = options;
    const params: Record<string, unknown> = {};
    let filter = '';
    if (kinds && kinds.length > 0) {
      filter += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    if (languages && languages.length > 0) {
      filter += ' AND language IN UNNEST(@langs)';
      params.langs = languages;
    }
    const legs = safe.map((sub, i) => {
      const lower = sub.toLowerCase();
      params[`pat${i}`] = `%${lower}%`;
      params[`sub${i}`] = lower;
      params[`term${i}`] = sub;
      const prefixClause = excludePrefix ? ` AND NOT STARTS_WITH(name_lower, @sub${i})` : '';
      return `(SELECT @term${i} AS term, ${NODE_COLS} FROM nodes
         WHERE name_lower LIKE @pat${i}${prefixClause}${filter}
         ORDER BY LENGTH(name) ASC LIMIT ${intLit(limit)})`;
    });
    try {
      const rows = await this.q<SpannerNodeRow & { term: string }>(legs.join('\nUNION ALL\n'), params);
      for (const row of rows) out.get(row.term)?.push({ node: rowToNode(row), score: 1.0 });
      return out;
    } catch {
      const results = await Promise.all(
        substrings.map((sub) => this.findNodesByNameSubstring(sub, options).catch(() => [] as SearchResult[]))
      );
      substrings.forEach((sub, i) => out.set(sub, results[i]!));
      return out;
    }
  }

  async findNodesByNameSubstring(
    substring: string,
    options: SearchOptions & { excludePrefix?: boolean } = {}
  ): Promise<SearchResult[]> {
    const shim = await this.shimQB();
    if (shim) return shim.qb.findNodesByNameSubstring(substring, options);
    const { kinds, languages, limit = 30, excludePrefix } = options;
    // SQLite LIKE is ASCII-case-insensitive; GoogleSQL LIKE is not — match
    // through the name_lower generated column to keep behavior identical.
    const sub = substring.toLowerCase().replace(/[%_]/g, '');
    const params: Record<string, unknown> = { pat: `%${sub}%` };
    let sql = `SELECT ${NODE_COLS} FROM nodes WHERE name_lower LIKE @pat`;
    if (excludePrefix) {
      sql += ' AND NOT STARTS_WITH(name_lower, @sub)';
      params.sub = sub;
    }
    if (kinds && kinds.length > 0) {
      sql += ' AND kind IN UNNEST(@kinds)';
      params.kinds = kinds;
    }
    if (languages && languages.length > 0) {
      sql += ' AND language IN UNNEST(@langs)';
      params.langs = languages;
    }
    sql += ` ORDER BY LENGTH(name) ASC LIMIT ${intLit(limit)}`;
    const rows = await this.q<SpannerNodeRow>(sql, params);
    return rows.map((row) => ({ node: rowToNode(row), score: 1.0 }));
  }

  // --- files ---

  async getFileByPath(filePath: string): Promise<FileRecord | null> {
    const rows = await this.q<SpannerFileRow>(
      'SELECT * FROM files WHERE path = @p',
      { p: filePath }
    );
    return rows[0] ? rowToFileRecord(rows[0]) : null;
  }

  /** Many file records in one round trip (batched `getFileByPath`). */
  async getFilesByPaths(paths: readonly string[]): Promise<Map<string, FileRecord>> {
    const out = new Map<string, FileRecord>();
    if (paths.length === 0) return out;
    const rows = await this.q<SpannerFileRow>(
      'SELECT * FROM files WHERE path IN UNNEST(@paths)',
      { paths: [...new Set(paths)] }
    );
    for (const r of rows) {
      const rec = rowToFileRecord(r);
      out.set(rec.path, rec);
    }
    return out;
  }

  /**
   * Stored source bodies, batched by path (E3 / task #54). Returns only paths
   * that HAVE a stored non-null body — a missing key means "no stored content"
   * (older push, or a file whose content exceeded the store cap). The
   * SourceProvider layer treats absence as "fall back to disk or as-built".
   */
  async getFileContents(paths: readonly string[]): Promise<Map<string, string>> {
    const out = new Map<string, string>();
    if (paths.length === 0) return out;
    // JOIN files and require the stored body's content_hash to EQUAL the
    // current files-row hash. A body left behind by an interrupted or
    // best-effort-skipped push (its hash no longer matches the marker) is
    // filtered out — served as ABSENT, never as the file's current source.
    // So a body is either exactly the indexed source or nothing.
    let rows: Array<{ path: string; content: string | null }>;
    try {
      rows = await this.q<{ path: string; content: string | null }>(
        `SELECT fc.path AS path, fc.content AS content
           FROM file_contents fc JOIN files f ON f.path = fc.path
          WHERE fc.path IN UNNEST(@paths) AND fc.content_hash = f.content_hash`,
        { paths: [...new Set(paths)] }
      );
    } catch (err) {
      // A graph database created before the file_contents table exists → no
      // stored bodies. Degrade to absent (the SourceProvider falls back to
      // as-built-unavailable), symmetric with the write path.
      const msg = err instanceof Error ? err.message : String(err);
      if (/table not found|file_contents/i.test(msg)) return out;
      throw err;
    }
    for (const r of rows) {
      if (typeof r.content === 'string') out.set(r.path, r.content);
    }
    return out;
  }

  /**
   * Write stored source bodies for the given files (E3 / task #54). One
   * batched write of single-row upserts, mirroring the slab stages. Rows
   * interleave in `files` (ON DELETE CASCADE), so they MUST be written AFTER
   * the parent `files` rows exist — callers invoke this only post-slab.
   * content_hash is the file's authoritative raw-text hash (identical to the
   * `files` row); never re-hash here.
   */
  async putFileContents(entries: Array<{ path: string; content: string; contentHash: string }>): Promise<void> {
    if (entries.length === 0) return;
    const groups = entries.map((e) =>
      this.group((g) => g.upsert('file_contents', {
        path: e.path,
        content: e.content,
        content_hash: e.contentHash,
      }))
    );
    try {
      await this.batchWrite(groups);
    } catch (err) {
      // A graph database created by a build that predates file_contents has no
      // such table. The READ path already degrades (getFileContents → empty),
      // so the WRITE path must too — skip storing bodies rather than failing the
      // whole push. The DB gains the table only on a fresh create (drop-repo +
      // index); until then it simply serves no stored bodies.
      const msg = err instanceof Error ? err.message : String(err);
      if (/table not found|file_contents/i.test(msg)) return;
      throw err;
    }
  }

  /** LIMIT-1 probe: does the remote graph carry ANY SCIP coverage? Cheap
   *  input to the #37 downgrade guard — never fetch the files table for it. */
  async scipCoverageExists(): Promise<boolean> {
    const rows = await this.q<{ one: number }>(
      "SELECT 1 AS one FROM files WHERE scip_doc_hash IS NOT NULL AND scip_doc_hash != '' LIMIT 1"
    );
    return rows.length > 0;
  }

  /** LIMIT-1 probe: does the remote graph contain ANY node or unresolved-ref
   *  rows? Distinguishes a genuinely empty database from a crash after
   *  Slab 0 Stage 1 (`nodes`/`unresolved_refs` written, `files` still empty). */
  async hasAnyGraphRows(): Promise<boolean> {
    const nodeRows = await this.q<{ one: number }>('SELECT 1 AS one FROM nodes LIMIT 1');
    if (nodeRows.length > 0) return true;
    const refRows = await this.q<{ one: number }>('SELECT 1 AS one FROM unresolved_refs LIMIT 1');
    return refRows.length > 0;
  }

  /** Return the subset of `filePaths` that currently have at least one `nodes`
   *  row in Spanner (served by `idx_nodes_file_line`'s `file_path` prefix —
   *  never scans `unresolved_refs`). Used by `pushGraphToSpanner` to avoid
   *  sending brand-new or untouched un-receipted files into `deleteFiles`. */
  async filterPathsWithRemoteNodes(filePaths: string[]): Promise<string[]> {
    if (filePaths.length === 0) return [];
    const CHUNK = 1000;
    const found: string[] = [];
    for (let i = 0; i < filePaths.length; i += CHUNK) {
      const paths = filePaths.slice(i, i + CHUNK);
      const rows = await this.q<{ file_path: string }>(
        'SELECT DISTINCT file_path FROM nodes WHERE file_path IN UNNEST(@paths)',
        { paths }
      );
      for (const r of rows) found.push(r.file_path);
    }
    return found;
  }

  async getAllFiles(): Promise<FileRecord[]> {
    const rows = await this.q<SpannerFileRow>('SELECT * FROM files ORDER BY path');
    return rows.map(rowToFileRecord);
  }

  /**
   * Stateless-writer hydration reads (task #25). Each is one batched query
   * scoped to the sync's changed-file set — never the whole graph.
   */

  /** ALL edges INTO any of `paths` (all kinds except contains), with target
   *  name/kind and source file for the #899 reattach snapshot. Deliberately
   *  does NOT exclude sources inside `paths`: the old `source_file_path NOT IN
   *  UNNEST(@paths)` referenced the key set negatively, which forbade splitting
   *  a large key list into concurrent chunks (a chunk-local NOT IN admits
   *  edges between chunks). The hydrate caller filters cross-file client-side
   *  against the FULL affected set instead — same result, and the query stays
   *  single-positive-IN and therefore chunkable. */
  async getIncomingEdgesForFiles(paths: string[]): Promise<Array<Edge & { targetName: string; targetKind: string; sourceFilePath: string }>> {
    if (paths.length === 0) return [];
    const rows = await this.q<SpannerEdgeRow & { target_name: string; target_kind: string; source_file_path: string }>(
      `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata,
              tgt.name AS target_name, tgt.kind AS target_kind, e.source_file_path
       FROM edges e
       JOIN nodes tgt ON tgt.id = e.target
       WHERE tgt.file_path IN UNNEST(@paths)
         AND e.kind != 'contains'
       ORDER BY e.id, e.target, e.kind`,
      { paths }
    );
    return rows.map((r) => ({
      ...rowToEdge(r),
      targetName: r.target_name,
      targetKind: r.target_kind,
      sourceFilePath: r.source_file_path,
    }));
  }

  /** All node rows of the given files (the changed set's OLD rows, so the
   *  #899 snapshot/delete path behaves exactly like the stateful writer). */
  async getNodesByFilePaths(paths: string[]): Promise<Node[]> {
    if (paths.length === 0) return [];
    const rows = await this.q<SpannerNodeRow>(
      `SELECT ${NODE_COLS} FROM nodes WHERE file_path IN UNNEST(@paths) ORDER BY id`,
      { paths }
    );
    return rows.map(rowToNode);
  }

  /** All edges SOURCED from nodes of the given files (bundle-shaped read,
   *  for the stateless writer's pre-push dirty-file re-hydration). */
  async getEdgesBySourceFiles(paths: string[]): Promise<Edge[]> {
    if (paths.length === 0) return [];
    const rows = await this.q<SpannerEdgeRow>(
      `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata
       FROM edges e JOIN nodes s ON s.id = e.id
       WHERE s.file_path IN UNNEST(@paths)
       ORDER BY e.id, e.target, e.kind`,
      { paths }
    );
    return rows.map(rowToEdge);
  }

  /** implements/extends edges whose TARGET is named one of `baseNames`,
   *  for the sync-scoped bridge re-synthesis family pull. */
  async getImplementsEdgesByTargetNames(baseNames: string[]): Promise<Edge[]> {
    if (baseNames.length === 0) return [];
    const rows = await this.q<SpannerEdgeRow>(
      `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata
       FROM edges e JOIN nodes t ON t.id = e.target
       WHERE e.kind IN ('implements', 'extends') AND t.name IN UNNEST(@names)
       ORDER BY e.id, e.target`,
      { names: baseNames }
    );
    return rows.map(rowToEdge);
  }

  /** contains edges + contained method nodes for a set of class ids.
   *  Projects the node side through the canonical NODE_COLS — a hand-written
   *  column list here previously named columns the Spanner schema doesn't have
   *  (start_col/doc_comment/parent_id), so the query failed the moment a
   *  changed file defined a supertype with remote implementers. Only the
   *  edge's parent key is aliased (e.id AS source); e.kind is not selected, so
   *  the node's own `kind` comes through unaliased for rowToNode. */
  async getMethodsOfClasses(classIds: string[]): Promise<{ edges: Edge[]; methods: Node[] }> {
    if (classIds.length === 0) return { edges: [], methods: [] };
    const nodeColsN = NODE_COLS.split(', ').map((c) => `n.${c}`).join(', ');
    const rows = await this.q<SpannerNodeRow & { source: string; target: string }>(
      `SELECT e.id AS source, e.target, ${nodeColsN}
       FROM edges e JOIN nodes n ON n.id = e.target
       WHERE e.kind = 'contains' AND e.id IN UNNEST(@ids) AND n.kind = 'method'
       ORDER BY e.id, e.target`,
      { ids: classIds }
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

  /** Failed retry-queue rows whose name_tail is in `tails` (the #1240 pull).
   *  `seq` is selected so a chunked caller can restore the global seq order
   *  after merging per-chunk results. */
  async getFailedRefsByTails(tails: string[]): Promise<Array<Record<string, unknown>>> {
    if (tails.length === 0) return [];
    return await this.q<Record<string, unknown>>(
      `SELECT seq, from_node_id, reference_name, reference_kind, line, col, candidates,
              file_path, language, status, name_tail
       FROM unresolved_refs WHERE status = 'failed' AND name_tail IN UNNEST(@tails)
       ORDER BY seq`,
      { tails }
    );
  }

  /** scip-verified override edges SOURCED from the given node ids — the
   *  hydrate pull, scoped to the nodes the scratch actually holds. (The old
   *  repo-wide variant selected every fact in the graph and relied on the
   *  scratch's FK drop to discard the unattached ones; at mega scale that read
   *  grew with total repo size while a delta sync kept only a sliver.)
   *  Chunkable: single positive IN on the interleave parent key. */
  async getVerifiedOverridesBySourceIds(ids: string[]): Promise<Edge[]> {
    if (ids.length === 0) return [];
    const rows = await this.q<SpannerEdgeRow>(
      `SELECT ${EDGE_COLS} FROM edges
       WHERE id IN UNNEST(@ids) AND kind = 'overrides' AND provenance = 'scip'
       ORDER BY target, id`,
      { ids: [...new Set(ids)] }
    );
    return rows.map(rowToEdge);
  }

  /** Integration-test / debug helper: the whole remote graph as name-based
   *  tuples, deterministically ordered — the golden-oracle comparison shape
   *  (same as the local dump-graph script). Never used on the serving path. */
  async dumpGraphForVerification(): Promise<{ nodes: string[]; edges: string[] }> {
    const nodeRows = await this.q<{ kind: string; name: string; file_path: string; start_line: number; end_line: number }>(
      'SELECT kind, name, file_path, start_line, end_line FROM nodes ORDER BY file_path, start_line, kind, name'
    );
    const edgeRows = await this.q<{ src: string; tgt: string; kind: string; line: number | null; prov: string }>(
      `SELECT s.file_path || ':' || s.name AS src, t.file_path || ':' || t.name AS tgt,
              e.kind AS kind, e.line AS line, COALESCE(e.provenance, '') AS prov
       FROM edges e JOIN nodes s ON s.id = e.id JOIN nodes t ON t.id = e.target
       ORDER BY src, tgt, kind, line`
    );
    return {
      nodes: nodeRows.map((r) => JSON.stringify(r)),
      edges: edgeRows.map((r) => JSON.stringify(r)),
    };
  }

  async getAllFilePaths(): Promise<string[]> {
    const rows = await this.q<{ path: string }>('SELECT path FROM files ORDER BY path');
    return rows.map((r) => r.path);
  }

  async getDependentFilePaths(filePath: string): Promise<string[]> {
    const rows = await this.q<{ fp: string }>(
      `SELECT DISTINCT src.file_path AS fp
       FROM edges e
       JOIN nodes tgt ON tgt.id = e.target
       JOIN nodes src ON src.id = e.id
       WHERE tgt.file_path = @p
         AND e.kind != 'contains'
         AND src.file_path != @p`,
      { p: filePath }
    );
    return rows.map((r) => r.fp);
  }

  async getDependencyFilePaths(filePath: string): Promise<string[]> {
    const rows = await this.q<{ fp: string }>(
      `SELECT DISTINCT tgt.file_path AS fp
       FROM edges e
       JOIN nodes src ON src.id = e.id
       JOIN nodes tgt ON tgt.id = e.target
       WHERE src.file_path = @p
         AND e.kind != 'contains'
         AND tgt.file_path != @p`,
      { p: filePath }
    );
    return rows.map((r) => r.fp);
  }

  async getNodeNamesByFiles(filePaths: string[]): Promise<string[]> {
    if (filePaths.length === 0) return [];
    const rows = await this.q<{ name: string }>(
      'SELECT DISTINCT name FROM nodes WHERE file_path IN UNNEST(@paths)',
      { paths: filePaths }
    );
    return rows.map((r) => r.name);
  }

  /** Which files contain a node named one of `lowerNames` (lowercased) —
   *  the INVERTED form of per-file name-set loading. The corroboration check
   *  only ever tests the query's ~16 tokens, so fetching (file, token) pairs
   *  is complete AND bounded by tokens, not by candidate-file count — the
   *  per-file form needed a cap, and the cap re-created a 9,788-RPC ladder
   *  on a query whose tokens define thousands of files. Indexed lookup. */
  async getFilesContainingLowerNames(lowerNames: string[]): Promise<Map<string, Set<string>>> {
    const out = new Map<string, Set<string>>();
    if (lowerNames.length === 0) return out;
    const rows = await this.q<{ file_path: string; name_lower: string }>(
      'SELECT DISTINCT file_path, name_lower FROM nodes WHERE name_lower IN UNNEST(@names)',
      { names: [...new Set(lowerNames)] }
    );
    for (const r of rows) {
      let set = out.get(r.file_path);
      if (!set) out.set(r.file_path, (set = new Set()));
      set.add(r.name_lower);
    }
    return out;
  }

  /** DISTINCT node names per file for MANY files in one query — the batched
   *  form of the per-file name-set loads (tier corroboration was measured
   *  issuing 92 per-file round trips on one vscode explore). */
  async getNodeNamesGroupedByFile(filePaths: string[]): Promise<Map<string, Set<string>>> {
    const out = new Map<string, Set<string>>();
    for (const p of filePaths) out.set(p, new Set());
    if (filePaths.length === 0) return out;
    const rows = await this.q<{ file_path: string; name: string }>(
      'SELECT DISTINCT file_path, name FROM nodes WHERE file_path IN UNNEST(@paths)',
      { paths: [...new Set(filePaths)] }
    );
    for (const r of rows) out.get(r.file_path)?.add(r.name);
    return out;
  }

  // --- stats / status / analytics ---

  async getStats(): Promise<GraphStats> {
    if (this.statsCache) return this.statsCache;
    const p = this.readAggregate<GraphStats>('agg_graph_stats')
      .then((hit) => (hit !== undefined ? hit : this.computeStats()));
    // Cache only on success — a transient failure must not pin an error for
    // the life of the process.
    this.statsCache = p;
    p.catch(() => {
      if (this.statsCache === p) this.statsCache = null;
    });
    return p;
  }

  /** Push-time precomputed aggregate from project_metadata; `undefined` when
   *  absent (old pushes) or unreadable — callers fall back to the live
   *  aggregate. One tiny indexed read replaces multi-second scans. */
  private async readAggregate<T>(key: string): Promise<T | undefined> {
    try {
      const raw = await this.getMetadata(key);
      if (raw === null) return undefined;
      return JSON.parse(raw) as T;
    } catch {
      return undefined;
    }
  }

  private async computeStats(): Promise<GraphStats> {
    // Four independent aggregate scans — issued together; the by-kind scans
    // also cover the totals, and the whole result is cached (see getStats).
    const [counts, nodeKindRows, edgeKindRows, langRows] = await Promise.all([
      this.q<{ node_count: number; edge_count: number; file_count: number }>(
        `SELECT
          (SELECT COUNT(*) FROM nodes) AS node_count,
          (SELECT COUNT(*) FROM edges) AS edge_count,
          (SELECT COUNT(*) FROM files) AS file_count`
      ).then((r) => r[0]),
      this.q<{ kind: string; count: number }>('SELECT kind, COUNT(*) AS count FROM nodes GROUP BY kind'),
      this.q<{ kind: string; count: number }>('SELECT kind, COUNT(*) AS count FROM edges GROUP BY kind'),
      this.q<{ language: string; count: number }>('SELECT language, COUNT(*) AS count FROM files GROUP BY language'),
    ]);
    const nodesByKind = {} as Record<NodeKind, number>;
    for (const row of nodeKindRows) nodesByKind[row.kind as NodeKind] = row.count;
    const edgesByKind = {} as Record<EdgeKind, number>;
    for (const row of edgeKindRows) edgesByKind[row.kind as EdgeKind] = row.count;
    const filesByLanguage = {} as Record<Language, number>;
    for (const row of langRows) filesByLanguage[row.language as Language] = row.count;
    return {
      nodeCount: counts?.node_count ?? 0,
      edgeCount: counts?.edge_count ?? 0,
      fileCount: counts?.file_count ?? 0,
      nodesByKind,
      edgesByKind,
      filesByLanguage,
      dbSizeBytes: 0, // meaningless for a network backend
      walSizeBytes: 0,
      lastUpdated: Date.now(),
    };
  }

  async getNodeAndEdgeCount(): Promise<{ nodes: number; edges: number }> {
    const [row] = await this.q<{ nodes: number; edges: number }>(
      'SELECT (SELECT COUNT(*) FROM nodes) AS nodes, (SELECT COUNT(*) FROM edges) AS edges'
    );
    return { nodes: row?.nodes ?? 0, edges: row?.edges ?? 0 };
  }

  async getUnresolvedReferencesCount(): Promise<number> {
    const [row] = await this.q<{ n: number }>('SELECT COUNT(*) AS n FROM unresolved_refs');
    return row?.n ?? 0;
  }

  /** The biggest contributors to the known-gaps backlog — which names the
   *  code keeps referencing without a definition in the graph (libc calls,
   *  vanishing macros, test-framework asserts…). Powers the portal's
   *  "top gaps" row so "why is unresolved so high" is answerable at a
   *  glance. Ties break alphabetically so the list is stable across polls. */
  async getTopUnresolvedRefNames(limit = 10): Promise<Array<{ name: string; count: number }>> {
    const rows = await this.q<{ name: string; n: number }>(
      `SELECT reference_name AS name, COUNT(*) AS n FROM unresolved_refs
       GROUP BY reference_name ORDER BY n DESC, name ASC LIMIT ${intLit(limit)}`
    );
    return rows.map((r) => ({ name: r.name, count: r.n }));
  }

  /** How many DISTINCT names make up the backlog — the "occurrences vs unique
   *  symbols" split. valkey: ~19.8k occurrences across ~1.7k names, because a
   *  handful (ASSERT_EQ, assert…) recur thousands of times. */
  async getUnresolvedDistinctCount(): Promise<number> {
    const [row] = await this.q<{ n: number }>(
      'SELECT COUNT(*) AS n FROM (SELECT DISTINCT reference_name FROM unresolved_refs)'
    );
    return row?.n ?? 0;
  }

  /** Edge count by provenance — the status portal's "compiler-verified %"
   *  differentiator. `scip` = compiler-verified, `tree-sitter` = syntactic,
   *  `heuristic` = a synthesizer's bridge. NULL provenance folds into
   *  `tree-sitter` so the split always sums to the edge total. */
  async getEdgeProvenanceCounts(kinds?: EdgeKind[]): Promise<Array<{ provenance: string; count: number }>> {
    const where = kinds && kinds.length > 0 ? 'WHERE kind IN UNNEST(@kinds)' : '';
    return this.q<{ provenance: string; count: number }>(
      `SELECT COALESCE(provenance, 'tree-sitter') AS provenance, COUNT(*) AS count
       FROM edges ${where} GROUP BY COALESCE(provenance, 'tree-sitter') ORDER BY count DESC`,
      where ? { kinds } : undefined
    );
  }

  /** Most-called node ids (calls-edge fan-in) — feeds the dashboard's
   *  repo-aware "e.g. <popular symbol>" search placeholder. */
  async getTopCallTargets(limit = 20): Promise<Array<{ id: string; count: number }>> {
    return this.q<{ id: string; count: number }>(
      `SELECT target AS id, COUNT(*) AS count FROM edges WHERE kind = 'calls'
       GROUP BY target ORDER BY count DESC LIMIT ${intLit(limit)}`
    );
  }

  async getLastIndexedAt(): Promise<number | null> {
    const [row] = await this.q<{ t: number | null }>('SELECT MAX(indexed_at) AS t FROM files');
    return row?.t ?? null;
  }

  /** Per-process cache for the dominant-file aggregate — a full edges scan
   *  (~390ms of explore wall at 100 PU) whose answer is constant between
   *  pushes. Same lifecycle as statsCache: shared in-flight, cleared on
   *  write, dropped on failure. */
  private dominantCache: Promise<{ filePath: string; edgeCount: number; nextEdgeCount: number } | null> | null = null;

  async getDominantFile(): Promise<{ filePath: string; edgeCount: number; nextEdgeCount: number } | null> {
    if (this.dominantCache) return this.dominantCache;
    const p = this.readAggregate<{ filePath: string; edgeCount: number; nextEdgeCount: number } | null>(
      'agg_dominant_file'
    ).then((hit) => (hit !== undefined ? hit : this.computeDominantFile()));
    this.dominantCache = p;
    p.catch(() => {
      if (this.dominantCache === p) this.dominantCache = null;
    });
    return p;
  }

  private async computeDominantFile(): Promise<{ filePath: string; edgeCount: number; nextEdgeCount: number } | null> {
    const rows = await this.q<{ file_path: string; edge_count: number }>(
      `SELECT n.file_path AS file_path, COUNT(*) AS edge_count
       FROM edges e
       JOIN nodes n ON e.id = n.id
       JOIN nodes m ON e.target = m.id
       WHERE n.file_path = m.file_path
       GROUP BY n.file_path
       ORDER BY edge_count DESC
       LIMIT 20`
    );
    const filtered = rows.filter((r) => !isLowValueFile(r.file_path));
    if (filtered.length === 0 || filtered[0]!.edge_count < 20) return null;
    return {
      filePath: filtered[0]!.file_path,
      edgeCount: filtered[0]!.edge_count,
      nextEdgeCount: filtered[1]?.edge_count ?? 0,
    };
  }

  async getTopRouteFile(): Promise<{ filePath: string; routeCount: number; totalRoutes: number } | null> {
    const rows = await this.q<{ file_path: string; cnt: number }>(
      `SELECT file_path, COUNT(*) AS cnt
       FROM nodes
       WHERE kind = 'route'
       GROUP BY file_path
       ORDER BY cnt DESC
       LIMIT 20`
    );
    const filtered = rows.filter((r) => !isLowValueFile(r.file_path));
    if (filtered.length === 0) return null;
    const totalRoutes = filtered.reduce((sum, r) => sum + r.cnt, 0);
    const top = filtered[0]!;
    if (totalRoutes < 3 || top.cnt < 3) return null;
    if (top.cnt / totalRoutes < 0.3) return null;
    return { filePath: top.file_path, routeCount: top.cnt, totalRoutes };
  }

  async getRoutingManifest(limit = 40): Promise<{
    entries: Array<{ url: string; handler: string; handlerFile: string; handlerLine: number; handlerKind: string }>;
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
       FROM nodes r
       JOIN edges e ON e.id = r.id
       JOIN nodes h ON e.target = h.id
       WHERE r.kind = 'route'
         AND e.kind IN ('references', 'calls')
         AND h.kind IN ('function', 'method', 'class')
       ORDER BY r.file_path, r.start_line
       LIMIT ${intLit(limit)}`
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
        handlerLine: r.handler_line,
        handlerKind: r.handler_kind,
      })),
      topHandlerFile,
      topHandlerFileCount,
      totalRoutes: filtered.length,
    };
  }

  // --- metadata / segment vocab ---

  async getMetadata(key: string): Promise<string | null> {
    const rows = await this.q<{ value: string }>(
      'SELECT value FROM project_metadata WHERE key = @k',
      { k: key }
    );
    return rows[0]?.value ?? null;
  }

  async setMetadata(key: string, value: string): Promise<void> {
    await this.ensureReady();
    try {
      await this.db.table('project_metadata').upsert({ key, value, updated_at: Date.now() });
    } catch (err) {
      this.onRpcError(err);
      throw err;
    }
  }

  /**
   * Compare-and-set a metadata key in ONE read-write transaction (registry
   * design §4.1 step 3 — the per-repo fence key). `allow` decides from the
   * current value (null = absent) whether the write may proceed; returns
   * whether it did. The read acquires the row's lock, so two racing CAS
   * calls serialize — exactly one of `allow(old)` views can win.
   */
  async casMetadata(
    key: string,
    next: string,
    allow: (current: string | null) => boolean
  ): Promise<boolean> {
    await this.ensureReady();
    try {
      return await this.db.runTransactionAsync(async (txn) => {
        const [rows] = await txn.run({
          sql: 'SELECT value FROM project_metadata WHERE key = @k',
          params: { k: key },
          json: true,
        });
        const current = (rows[0]?.value as string | undefined) ?? null;
        if (!allow(current)) {
          txn.end();
          return false;
        }
        txn.upsert('project_metadata', { key, value: next, updated_at: Date.now() });
        await txn.commit();
        return true;
      });
    } catch (err) {
      this.onRpcError(err);
      throw err;
    }
  }

  /**
   * Upsert a batch of metadata entries atomically, optionally guarded by a
   * predicate over another key read IN the same transaction (registry
   * design §4.3 rule 3: stampMetadata must not let a finishing zombie
   * overwrite a newer writer's values). Returns false — writing nothing —
   * when the guard rejects.
   */
  async stampMetadataAtomic(
    entries: Record<string, string>,
    guard?: { key: string; expect: (current: string | null) => boolean }
  ): Promise<boolean> {
    await this.ensureReady();
    try {
      return await this.db.runTransactionAsync(async (txn) => {
        if (guard) {
          const [rows] = await txn.run({
            sql: 'SELECT value FROM project_metadata WHERE key = @k',
            params: { k: guard.key },
            json: true,
          });
          const current = (rows[0]?.value as string | undefined) ?? null;
          if (!guard.expect(current)) {
            txn.end();
            return false;
          }
        }
        const now = Date.now();
        txn.upsert(
          'project_metadata',
          Object.entries(entries).map(([key, value]) => ({ key, value, updated_at: now }))
        );
        await txn.commit();
        return true;
      });
    } catch (err) {
      this.onRpcError(err);
      throw err;
    }
  }

  async getSegmentNameCounts(segments: string[]): Promise<Map<string, number>> {
    if (segments.length === 0) return new Map();
    const rows = await this.q<{ segment: string; n: number }>(
      `SELECT segment, COUNT(*) AS n FROM name_segment_vocab
       WHERE segment IN UNNEST(@segs) GROUP BY segment`,
      { segs: segments }
    );
    return new Map(rows.map((r) => [r.segment, r.n]));
  }

  async getSegmentCoOccurrence(
    variants: Array<{ segment: string; word: string }>,
    minWords: number,
    limit: number
  ): Promise<Array<{ name: string; matches: number }>> {
    if (variants.length === 0) return [];
    // Fold variants back to their original word inside SQL, same as SQLite
    // (#1146) — via an UNNEST(STRUCT) join instead of a CASE ladder.
    const rows = await this.q<{ name: string; matches: number }>(
      `SELECT v.name, COUNT(DISTINCT m.word) AS matches
       FROM name_segment_vocab v
       JOIN UNNEST(@pairs) AS m ON v.segment = m.segment
       GROUP BY v.name
       HAVING matches >= ${intLit(minWords)}
       ORDER BY matches DESC, LENGTH(v.name) ASC
       LIMIT ${intLit(limit)}`,
      { pairs: variants }
    );
    return rows;
  }

  async getNamesForSegment(segment: string, limit: number): Promise<string[]> {
    const rows = await this.q<{ name: string }>(
      `SELECT name FROM name_segment_vocab WHERE segment = @s ORDER BY LENGTH(name) ASC LIMIT ${intLit(limit)}`,
      { s: segment }
    );
    return rows.map((r) => r.name);
  }

  async getDistinctNodeNames(limit: number, offset: number): Promise<string[]> {
    const rows = await this.q<{ name: string }>(
      `SELECT DISTINCT name FROM nodes WHERE kind NOT IN ('file', 'import')
       ORDER BY name LIMIT ${intLit(limit)} OFFSET ${intLit(offset)}`
    );
    return rows.map((r) => r.name);
  }

  // ===========================================================================
  // Write path (phase 3 — docs/design/spanner-backend.md §5)
  // ===========================================================================

  /**
   * Apply mutation groups via `batchWriteAtLeastOnce`, chunked by group count
   * and UTF-8 byte budget. Groups are deliberately SMALL (single-row) — a group
   * is only the unit of atomicity and retry, and the server batches internally,
   * so tiny groups cost nothing while giving the finest-grained partial-failure
   * reporting. `withByteMeter` enforces at runtime that every group uses only
   * idempotent mutations (no `.insert()`), and `runBatchWriteChunkWithRetry`
   * tracks `BatchWriteResponse.indexes` so retries resend ONLY uncommitted /
   * unacknowledged groups.
   */
  private async batchWrite(groups: SpannerMutationGroup[]): Promise<void> {
    // Single-row groups, batched up to ~10K per request: a BatchWrite request
    // amortizes per-RPC cost across thousands of tiny atomic units. 500 was
    // 20x below the practical per-request budget and made large pushes
    // RPC-bound. Env-tunable for throughput experiments per backend.
    const GROUPS_PER_REQUEST = Number(process.env.SPANNERCG_BATCHWRITE_GROUPS ?? 10000);
    // Transient failures (codes 4/8/10/13/14, excluding message-size 8, plus
    // dropped connections) retry only the uncommitted subset of each chunk.
    const MAX_ATTEMPTS = 4;
    const sendChunk = (chunk: SpannerMutationGroup[]): Promise<void> =>
      runBatchWriteChunkWithRetry({
        label: 'Spanner',
        chunk,
        maxAttempts: MAX_ATTEMPTS,
        backoffMs: (attempt) => jitteredBackoffMs(attempt),
        beforeAttempt: () => this.ensureReady(),
        openStream: (reqGroups) => this.db.batchWriteAtLeastOnce(reqGroups),
        onRpcError: (e) => this.onRpcError(e),
        wrapStreamError: (e) => SpannerStore.asBackendError(e),
        getGroupTargets: (g) => this.groupTargets.get(g),
      });
    // Concurrent in-flight requests WITHIN this call: groups are independent
    // atomic units using idempotent mutations (`upsert`/`deleteRows`/`update`),
    // so parallel chunks cannot interleave into wrong state — and callers
    // already sequence dependent stages (nodes→edges→files) across separate
    // batchWrite calls. Default 1 preserves historical behavior.
    const CONCURRENCY = SpannerStore.envConcurrency('SPANNERCG_BATCHWRITE_CONCURRENCY', 1);
    // Requests are bounded by BYTES as well as by group count: Spanner rejects
    // any request over 100MiB, and count alone says nothing about size — a
    // stored-source push of ~24KB average file bodies (roslyn) built a ~237MB
    // request at 10,000 groups and failed deterministically. Group sizes were
    // estimated at construction (see group()); a group with no recorded size
    // charges a conservative default.
    const MAX_BYTES = resolveByteBudget();
    const sizeOf = (g: SpannerMutationGroup): number => this.groupBytes.get(g) ?? 1024;
    for (const g of groups) {
      const est = sizeOf(g);
      if (est > SPANNER_REQUEST_HARD_LIMIT * 0.95) {
        throw new Error(
          `A single Spanner mutation group is ~${Math.round(est / 1024 / 1024)}MB — over Spanner's 100MiB ` +
          `per-request limit and impossible to send. This indicates a single oversized row; please report it.`
        );
      }
    }
    const chunks = chunkByBudget(groups, sizeOf, GROUPS_PER_REQUEST, MAX_BYTES);
    let next = 0;
    let firstError: unknown = null;
    const worker = async (): Promise<void> => {
      while (firstError === null) {
        const mine = next++;
        if (mine >= chunks.length) return;
        try {
          await sendChunk(chunks[mine]!);
        } catch (e) {
          if (firstError === null) firstError = e;
          return;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, chunks.length || 1) }, () => worker()));
    if (firstError !== null) throw firstError;
  }

  /** Per-group serialized-size estimates and `{ table, key }` target metadata,
   *  recorded as groups are built. WeakMap so group lifetime is unchanged. */
  private groupBytes = new WeakMap<SpannerMutationGroup, number>();
  private groupTargets = new WeakMap<SpannerMutationGroup, GroupTargetMeta[]>();

  private group(build: (g: SpannerMutationGroup) => void): SpannerMutationGroup {
    const g = new this.mod.MutationGroup();
    let bytes = 0;
    const targets: GroupTargetMeta[] = [];
    build(withByteMeter(g, (n) => { bytes += n; }, { onMutation: (m) => targets.push(m) }));
    this.groupBytes.set(g, bytes);
    this.groupTargets.set(g, targets);
    return g;
  }

  private static nodeToRow(node: Node, fileSeq: number): Record<string, unknown> {
    return {
      id: node.id,
      kind: node.kind,
      name: clampIndexedString(node.name),
      qualified_name: clampIndexedString(node.qualifiedName, 4000),
      file_path: clampIndexedString(node.filePath),
      language: node.language,
      start_line: Math.trunc(node.startLine),
      end_line: Math.trunc(node.endLine),
      start_column: Math.trunc(node.startColumn),
      end_column: Math.trunc(node.endColumn),
      docstring: node.docstring ?? null,
      signature: node.signature ?? null,
      visibility: node.visibility ?? null,
      is_exported: node.isExported === true,
      is_async: node.isAsync === true,
      is_static: node.isStatic === true,
      is_abstract: node.isAbstract === true,
      decorators: node.decorators ? JSON.stringify(node.decorators) : null,
      type_parameters: node.typeParameters ? JSON.stringify(node.typeParameters) : null,
      return_type: node.returnType ?? null,
      file_seq: fileSeq,
      updated_at: Math.trunc(node.updatedAt ?? Date.now()),
    };
  }

  /**
   * Vocab rows for one node — the (segment → name) pairs prose search looks
   * up. Both columns form name_segment_vocab's PRIMARY KEY, so the pair
   * counts toward Spanner's 8,192-byte key cap: the name must go through the
   * SAME clamp nodeToRow applies, or a single pathological identifier kills
   * the entire push (valkey's valkeymodule.h — a macro-collapsed 21,838-byte
   * "function" name — did exactly that). Clamping before splitting keeps
   * every vocab row pointing at the name as remotely stored; segments are
   * ≤32 chars by construction, so the clamped pair sits far inside budget.
   */
  static vocabRowsForNode(node: Pick<Node, 'name' | 'kind'>): Array<{ segment: string; name: string }> {
    if (node.kind === 'file' || node.kind === 'import') return [];
    const name = clampIndexedString(node.name);
    return splitIdentifierSegments(name).map((segment) => ({ segment, name }));
  }

  private static edgeToRow(edge: Edge, sourceFilePath?: string): Record<string, unknown> {
    const sfp = sourceFilePath ?? edge.sourceFilePath;
    if (!sfp) {
      // NOT NULL column: every writer must know the source's file. Bundles
      // pass their own file path; restored fan-in edges carry it from the
      // local join. Failing loudly beats writing a lie.
      throw new Error(`edge ${edge.source}→${edge.target} (${edge.kind}) has no source file path`);
    }
    return {
      id: edge.source, // interleave parent key = source node id
      target: edge.target,
      kind: edge.kind,
      line_key: Math.trunc(edge.line ?? -1),
      col_key: Math.trunc(edge.column ?? -1),
      line: edge.line == null ? null : Math.trunc(edge.line),
      col: edge.column == null ? null : Math.trunc(edge.column),
      provenance: edge.provenance ?? null,
      metadata: edge.metadata ? JSON.stringify(edge.metadata) : null,
      source_file_path: sfp,
    };
  }

  private static edgeIdentity(edge: Edge): string {
    return `${edge.source}|${edge.target}|${edge.kind}|${edge.line ?? -1}|${edge.column ?? -1}`;
  }

  /**
   * Deterministic 36-char UUIDv8-shaped key for an `unresolved_refs` row.
   * Computed over unclamped `(filePath, fromNodeId, referenceName, referenceKind,
   * line, col, dupOrdinal)` so:
   *  1. Replaying a `MutationGroup` or re-pushing an un-receipted file after
   *     a Stage-1 crash hits the exact same PK via `upsert()` (zero
   *     `ALREADY_EXISTS` and zero duplicate rows).
   *  2. Distinct exact-duplicate unresolved refs within the same file bundle
   *     receive monotonically increasing `dupOrdinal` (`0, 1, ...`), keeping
   *     local SQLite and remote Spanner row counts 1:1 without schema changes.
   */
  static deterministicRefId(ref: UnresolvedReference, dupOrdinal = 0): string {
    const d = createHash('sha256')
      .update(ref.filePath ?? '').update('\0')
      .update(ref.fromNodeId).update('\0')
      .update(ref.referenceName).update('\0')
      .update(ref.referenceKind).update('\0')
      .update(String(Math.trunc(ref.line))).update('\0')
      .update(String(Math.trunc(ref.column))).update('\0')
      .update(String(dupOrdinal))
      .digest();
    // Stamp RFC 9562 version 8 (custom deterministic) + variant 10xx bits.
    d[6] = (d[6]! & 0x0f) | 0x80;
    d[8] = (d[8]! & 0x3f) | 0x80;
    const hex = d.subarray(0, 16).toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
  }

  private refToRow(ref: UnresolvedReference, dupOrdinal = 0): Record<string, unknown> {
    return {
      ref_id: SpannerStore.deterministicRefId(ref, dupOrdinal),
      seq: this.refSeq++,
      from_node_id: ref.fromNodeId,
      reference_name: clampIndexedString(ref.referenceName),
      reference_kind: ref.referenceKind,
      line: Math.trunc(ref.line),
      col: Math.trunc(ref.column),
      candidates: ref.candidates ? JSON.stringify(ref.candidates) : null,
      file_path: clampIndexedString(ref.filePath ?? ''),
      language: ref.language ?? 'unknown',
      // Preserve retry-queue state when present (stateless writer, task #25):
      // a parked-as-failed ref must round-trip through Spanner with its tail,
      // or the #1240 second-chance retry dies with the local database.
      status: (ref as { status?: string }).status ?? 'pending',
      name_tail: clampIndexedString((ref as { nameTail?: string }).nameTail ?? ''),
    };
  }

  /**
   * Store extraction output for a batch of files — the Spanner equivalent of
   * per-file `storeFileBundle` transactions, restructured as the THREE-STAGE
   * flush the interleaved schema requires (an interleaved edge's parent node
   * must exist at insert):
   *   1. node rows + unresolved refs + segment vocab
   *   2. edge rows (only after every stage-1 group landed)
   *   3. `files` rows (only after stage 2) — a crash between stages leaves
   *      orphan rows but no `files` row, so the file re-indexes and
   *      idempotent `upsert` + pre-push cleanup heals everything.
   *
   * A bundle's `edges` are the edges its file OWNS (source node lives in the
   * file). `file_seq` stamps extraction order per file — the Spanner
   * replacement for SQLite rowid ordering (§4.4).
   */
  async storeFileBundles(
    bundles: Array<{ nodes: Node[]; edges: Edge[]; refs: UnresolvedReference[]; file: FileRecord }>
  ): Promise<void> {
    if (bundles.length === 0) return;
    this.namesCache = null;
    this.statsCache = null;
    this.dominantCache = null;
    this.dropSearchShim();

    // --- stage 1: nodes + refs + vocab ---
    const stage1: SpannerMutationGroup[] = [];
    const vocabSeen = new Set<string>();
    const refTupleCounts = new Map<string, number>();
    for (const bundle of bundles) {
      bundle.nodes.forEach((node, i) => {
        stage1.push(this.group((g) => g.upsert('nodes', SpannerStore.nodeToRow(node, i))));
        for (const row of SpannerStore.vocabRowsForNode(node)) {
          const key = `${row.segment}|${row.name}`;
          if (vocabSeen.has(key)) continue;
          vocabSeen.add(key);
          stage1.push(this.group((g) => g.upsert('name_segment_vocab', row)));
        }
      });
      for (const ref of bundle.refs) {
        const sig =
          `${ref.filePath ?? ''}\0${ref.fromNodeId}\0${ref.referenceName}\0` +
          `${ref.referenceKind}\0${Math.trunc(ref.line)}\0${Math.trunc(ref.column)}`;
        const dupOrdinal = refTupleCounts.get(sig) ?? 0;
        refTupleCounts.set(sig, dupOrdinal + 1);
        stage1.push(this.group((g) => g.upsert('unresolved_refs', this.refToRow(ref, dupOrdinal))));
      }
    }
    await this.batchWrite(stage1);

    // --- stage 2: edges (dedup on the identity PK first — SQLite's
    // INSERT OR IGNORE via idx_edges_identity, done client-side) ---
    const stage2: SpannerMutationGroup[] = [];
    const seenEdge = new Set<string>();
    for (const bundle of bundles) {
      for (const edge of bundle.edges) {
        const key = SpannerStore.edgeIdentity(edge);
        if (seenEdge.has(key)) continue;
        seenEdge.add(key);
        stage2.push(this.group((g) => g.upsert('edges', SpannerStore.edgeToRow(edge, bundle.file.path))));
      }
    }
    await this.batchWrite(stage2);

    // --- stage 3: files ---
    const stage3 = bundles.map((bundle) =>
      this.group((g) =>
        g.upsert('files', {
          path: bundle.file.path,
          content_hash: bundle.file.contentHash,
          language: bundle.file.language,
          size: Math.trunc(bundle.file.size),
          modified_at: Math.trunc(bundle.file.modifiedAt),
          indexed_at: Math.trunc(bundle.file.indexedAt),
          node_count: Math.trunc(bundle.file.nodeCount ?? bundle.nodes.length),
          errors: bundle.file.errors ? JSON.stringify(bundle.file.errors) : null,
          scip_doc_hash: bundle.file.scipDocHash ?? null,
          extractor_version: bundle.file.extractorVersion ?? null,
        })
      )
    );
    await this.batchWrite(stage3);
  }

  /**
   * Remove files and every row hanging off them — the Spanner
   * delete-by-file. Outgoing edges cascade with their source nodes
   * (interleave `ON DELETE CASCADE`); INCOMING cross-file edges into the
   * deleted nodes are collected and deleted explicitly FIRST, so no dangling
   * edge ever points at a missing node. Refs and file rows go by key range.
   */
  async deleteFiles(filePaths: string[]): Promise<void> {
    if (filePaths.length === 0) return;
    this.namesCache = null;
    this.statsCache = null;
    this.dominantCache = null;
    this.dropSearchShim();
    // Bounded requests throughout: an unbounded UNNEST over tens of
    // thousands of paths exceeded Omni's read deadline outright (observed
    // healing a partially-pushed IntelliJ database), and even on real
    // Spanner giant reads/planning are the wrong shape. Per-chunk deletes
    // are idempotent, so a death converges on retry regardless of which
    // subset of chunks completed — a finished chunk's files are simply
    // un-receipted and re-push later; an interrupted chunk's marker rows
    // survive (marker-last below) and re-enter it into toDelete.
    // An incoming edge whose doomed SOURCE lives in another chunk gets an
    // explicit delete here AND dies with its node there: also idempotent.
    const PATH_CHUNK = 500;
    const ID_CHUNK = 5000;

    // The chunk READS get the same transient-retry batchWrite has: 6
    // concurrent read+commit chains materially raise UNAVAILABLE exposure on
    // a memory-capped local endpoint (Omni), and a single dropped read would
    // otherwise abort the whole delete phase. Reads are side-effect-free, so
    // retrying is strictly safe.
    const qRetry = async <T>(sql: string, params: Record<string, unknown>): Promise<T[]> => {
      for (let attempt = 1; ; attempt++) {
        try {
          return await this.q<T>(sql, params);
        } catch (e) {
          if (attempt >= 4 || !SpannerStore.isTransient(e)) throw e;
          await new Promise((r) => setTimeout(r, jitteredBackoffMs(attempt)));
        }
      }
    };

    const chunks: string[][] = [];
    for (let i = 0; i < filePaths.length; i += PATH_CHUNK) {
      chunks.push(filePaths.slice(i, i + PATH_CHUNK));
    }

    const deleteChunk = async (paths: string[]): Promise<void> => {
      const nodeRows = await qRetry<{ id: string }>(
        'SELECT id FROM nodes WHERE file_path IN UNNEST(@paths)',
        { paths }
      );
      const nodeIds = nodeRows.map((r) => r.id);
      const deleted = new Set(nodeIds);

      if (nodeIds.length > 0) {
        // Incoming edges into the doomed nodes from SURVIVING sources — the
        // cascade only covers edges whose SOURCE dies. Under concurrent
        // chunks the source may die in a PARALLEL chunk between our read and
        // this delete; deleting an already-cascaded edge row is a legal
        // no-op in Spanner, so either interleaving converges.
        for (let j = 0; j < nodeIds.length; j += ID_CHUNK) {
          const ids = nodeIds.slice(j, j + ID_CHUNK);
          const incoming = await qRetry<{
            id: string;
            target: string;
            kind: string;
            line_key: number;
            col_key: number;
          }>(
            'SELECT id, target, kind, line_key, col_key FROM edges WHERE target IN UNNEST(@ids)',
            { ids }
          );
          const crossFile = incoming.filter((e) => !deleted.has(e.id));
          if (crossFile.length > 0) {
            await this.batchWrite(
              crossFile.map((e) =>
                this.group((g) =>
                  g.deleteRows('edges', [[e.id, e.target, e.kind, e.line_key, e.col_key]])
                )
              )
            );
          }
        }
      }

      // Served directly by `idx_unresolved_file_path` in schema.spanner.sql
      // without scanning all `unresolved_refs` rows or filtering client-side.
      const refIds = (
        await qRetry<{ ref_id: string }>(
          'SELECT ref_id FROM unresolved_refs WHERE file_path IN UNNEST(@paths)',
          { paths }
        )
      ).map((r) => r.ref_id);

      // Data rows first, files marker rows in a SEPARATE request afterwards
      // (marker-last). BatchWrite groups commit independently and unordered,
      // so a single request could land a file's marker delete before its
      // node deletes; a kill in that window would leave stale nodes with no
      // files row — the re-diff would then classify the file as fresh
      // (nothing to delete) and the stale nodes would linger forever.
      // Marker-last means a kill always leaves the marker behind, the
      // fingerprint mismatch re-enters the file into toDelete, and this
      // chunk re-runs to convergence. (The historical caveat here — files
      // selected by --force-full carrying marker fingerprints EQUAL to local,
      // unreachable by a plain-push retry — died with the flag: rebuilds are
      // now drop-repo + index, where every delete happens database-wide and
      // the re-index starts from an empty remote.)
      const dataStage: SpannerMutationGroup[] = [
        ...nodeIds.map((id) => this.group((g) => g.deleteRows('nodes', [id]))),
        ...refIds.map((id) => this.group((g) => g.deleteRows('unresolved_refs', [id]))),
      ];
      if (dataStage.length > 0) await this.batchWrite(dataStage);
      await this.batchWrite(paths.map((p) => this.group((g) => g.deleteRows('files', [p]))));
    };
    // Chunks run CONCURRENTLY (bounded pool): they are independent by
    // construction — nodes/refs/files rows partition by file path, so the
    // only rows two chunks can both touch are cross-chunk edges, and those
    // deletes are idempotent (see above). Sequential dispatch made a
    // migration-scale delete (55K files on the 10-node validation run) a
    // chain of ~550 round trips: 9 minutes with the instance mostly idle.
    const CONCURRENCY = SpannerStore.envConcurrency('SPANNERCG_DELETE_CONCURRENCY', 6);
    // In-flight visibility for migration-scale deletes: persistent per-10%
    // lines as chunks COMPLETE, quiet for ordinary incremental tiers.
    const progressStep = filePaths.length >= 5000 ? Math.max(1, Math.floor(filePaths.length / 10)) : 0;
    let filesDone = 0;
    let nextProgress = progressStep;
    let next = 0;
    let firstError: unknown = null;
    const worker = async (): Promise<void> => {
      while (firstError === null) {
        const mine = next++;
        if (mine >= chunks.length) return;
        try {
          await deleteChunk(chunks[mine]!);
        } catch (e) {
          if (firstError === null) firstError = e;
          return;
        }
        filesDone += chunks[mine]!.length;
        if (progressStep && filesDone >= nextProgress && filesDone < filePaths.length) {
          console.log(`Spanner push: ${filesDone}/${filePaths.length} stale files deleted`);
          while (nextProgress <= filesDone) nextProgress += progressStep;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, chunks.length || 1) }, () => worker()));
    if (firstError !== null) throw firstError;
  }

  /**
   * Persist resolved edges (the resolution pass's output). InsertOrUpdate on
   * the identity PK = SQLite's `INSERT OR IGNORE` against
   * idx_edges_identity. Returns how many DISTINCT edges were written.
   */
  async insertEdges(edges: Edge[]): Promise<number> {
    if (edges.length === 0) return 0;
    const groups: SpannerMutationGroup[] = [];
    const seen = new Set<string>();
    for (const edge of edges) {
      const key = SpannerStore.edgeIdentity(edge);
      if (seen.has(key)) continue;
      seen.add(key);
      groups.push(this.group((g) => g.upsert('edges', SpannerStore.edgeToRow(edge))));
    }
    await this.batchWrite(groups);
    return seen.size;
  }

  /** Read unresolved refs in `(seq, ref_id)` order. Pass `afterRefId` alongside
   *  `afterSeq` for exact composite keyset pagination when `seq` ties exist
   *  across multiple writer processes (`refSeq` restarts at 0 per process). */
  async getUnresolvedRefs(
    afterSeq = -1,
    limit = 1000,
    afterRefId?: string
  ): Promise<Array<UnresolvedReference & { refId: string; seq: number }>> {
    const cursorPred =
      afterRefId !== undefined
        ? `(seq > ${intLit(afterSeq)} OR (seq = ${intLit(afterSeq)} AND ref_id > @afterRefId))`
        : `seq > ${intLit(afterSeq)}`;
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
      `SELECT ref_id, seq, from_node_id, reference_name, reference_kind, line, col,
              candidates, file_path, language
       FROM unresolved_refs
       WHERE status = 'pending' AND ${cursorPred}
       ORDER BY seq, ref_id LIMIT ${intLit(limit)}`,
      afterRefId !== undefined ? { afterRefId } : undefined
    );
    return rows.map((r) => ({
      refId: r.ref_id,
      seq: r.seq,
      fromNodeId: r.from_node_id,
      referenceName: r.reference_name,
      referenceKind: r.reference_kind as UnresolvedReference['referenceKind'],
      line: r.line,
      column: r.col,
      candidates: r.candidates ? (JSON.parse(r.candidates) as string[]) : undefined,
      filePath: r.file_path,
      language: r.language as Language,
    }));
  }

  // ===========================================================================
  // Server-side graph traversal (GQL over the cg_graph property graph) —
  // spanner-backend.md §10.1. Used by the remote-attach serving path; every
  // query is anchored on the low-cardinality side (the maintainer's tuning
  // rule: 6.9s -> 62ms on a dense hub) and parameterized for plan caching.
  // ===========================================================================

  /**
   * One shortest-path WITNESS per reachable named sink from a seed, deepest
   * first — the server-side replacement for explore's per-node flow BFS. The
   * ≤1-unnamed-bridge rule is validated by the CALLER on the returned path
   * ids (GQL cannot express adjacent-pair constraints in a quantified path).
   */
  async gqlFlowWitnesses(
    seedId: string,
    sinkIds: string[]
  ): Promise<Array<{ sink: string; hops: number; pathIds: string[] }>> {
    if (sinkIds.length === 0) return [];
    const rows = await this.q<{ sink: string; hops: number; pj: unknown }>(
      `GRAPH cg_graph
       MATCH p = ANY SHORTEST (a:Symbol WHERE a.id = @a)-[e:Ref WHERE e.kind = 'calls']->{1,7}(b:Symbol WHERE b.id IN UNNEST(@sinks) AND b.id <> @a)
       RETURN b.id AS sink, ARRAY_LENGTH(EDGES(p)) AS hops, SAFE_TO_JSON(p) AS pj
       ORDER BY hops DESC`,
      { a: seedId, sinks: sinkIds }
    );
    return rows.map((r) => {
      const pathIds: string[] = [];
      try {
        for (const el of r.pj as Array<{ kind?: string; properties?: { id?: string } }>) {
          if (el.kind === 'node' && el.properties?.id) pathIds.push(el.properties.id);
        }
      } catch {
        /* path JSON shape drift — caller treats empty as unverifiable */
      }
      return { sink: r.sink, hops: r.hops, pathIds };
    });
  }

  /**
   * MULTI-SEED flow witnesses: one query for every (seed, sink) pair instead
   * of one query per seed. Same `ANY SHORTEST` semantics; the caller groups
   * by seed and keeps the deepest VALID witness per seed exactly as before.
   * Measured: 8 per-seed queries cost ~8x a single query's CPU on a small
   * instance — merging removes that multiplier.
   */
  async gqlFlowWitnessesMulti(
    seedIds: string[],
    sinkIds: string[]
  ): Promise<Map<string, Array<{ sink: string; hops: number; pathIds: string[] }>>> {
    const out = new Map<string, Array<{ sink: string; hops: number; pathIds: string[] }>>();
    for (const id of seedIds) out.set(id, []);
    if (seedIds.length === 0 || sinkIds.length === 0) return out;
    const rows = await this.q<{ seed: string; sink: string; hops: number; pj: unknown }>(
      `GRAPH cg_graph
       MATCH p = ANY SHORTEST (a:Symbol WHERE a.id IN UNNEST(@seeds))-[e:Ref WHERE e.kind = 'calls']->{1,7}(b:Symbol WHERE b.id IN UNNEST(@sinks))
       WHERE a.id <> b.id
       RETURN a.id AS seed, b.id AS sink, ARRAY_LENGTH(EDGES(p)) AS hops, SAFE_TO_JSON(p) AS pj
       ORDER BY hops DESC`,
      { seeds: seedIds, sinks: sinkIds }
    );
    for (const r of rows) {
      const pathIds: string[] = [];
      try {
        for (const el of r.pj as Array<{ kind?: string; properties?: { id?: string } }>) {
          if (el.kind === 'node' && el.properties?.id) pathIds.push(el.properties.id);
        }
      } catch {
        /* path JSON shape drift */
      }
      out.get(r.seed)?.push({ sink: r.sink, hops: r.hops, pathIds });
    }
    return out;
  }

  /**
   * The ≤2-hop mixed-direction neighborhood of MANY anchors in one wave —
   * six direction-sequence legs, each covering every anchor via UNNEST, so
   * the whole prefetch is 6 queries regardless of anchor count.
   */
  async gqlNeighborhoodIdsMulti(ids: string[]): Promise<string[]> {
    if (ids.length === 0) return [];
    const H = '@{FORCE_INDEX=_BASE_TABLE}';
    const legs = [
      `MATCH TRAIL (a:Symbol WHERE a.id IN UNNEST(@ids))-[${H}e:Ref]->(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id IN UNNEST(@ids))<-[${H}e:Ref]-(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id IN UNNEST(@ids))-[${H}e1:Ref]->(m:Symbol)-[${H}e2:Ref]->(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id IN UNNEST(@ids))<-[${H}e1:Ref]-(m:Symbol)<-[${H}e2:Ref]-(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id IN UNNEST(@ids))-[${H}e1:Ref]->(m:Symbol)<-[${H}e2:Ref]-(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id IN UNNEST(@ids))<-[${H}e1:Ref]-(m:Symbol)-[${H}e2:Ref]->(n:Symbol) RETURN DISTINCT n.id`,
    ];
    const results = await Promise.all(
      legs.map((leg) => this.q<{ id: string }>(`GRAPH cg_graph\n${leg}`, { ids }).catch(() => []))
    );
    const out = new Set<string>(ids);
    for (const rows of results) for (const r of rows) out.add(r.id);
    return [...out];
  }

  /**
   * The ≤2-hop mixed-direction neighborhood of a node — six direction-
   * sequence legs (out, in, out-out, in-in, out-in, in-out) fired in
   * PARALLEL; their union equals the client's `both`-direction BFS
   * reachability exactly (parity-verified; the naive undirected quantifier
   * measured 10-15s on hub anchors, this form 165-900ms).
   */
  async gqlNeighborhoodIds(id: string): Promise<string[]> {
    const H = '@{FORCE_INDEX=_BASE_TABLE}';
    const legs = [
      `MATCH TRAIL (a:Symbol WHERE a.id = @id)-[${H}e:Ref]->(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id = @id)<-[${H}e:Ref]-(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id = @id)-[${H}e1:Ref]->(m:Symbol)-[${H}e2:Ref]->(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id = @id)<-[${H}e1:Ref]-(m:Symbol)<-[${H}e2:Ref]-(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id = @id)-[${H}e1:Ref]->(m:Symbol)<-[${H}e2:Ref]-(n:Symbol) RETURN DISTINCT n.id`,
      `MATCH TRAIL (a:Symbol WHERE a.id = @id)<-[${H}e1:Ref]-(m:Symbol)-[${H}e2:Ref]->(n:Symbol) RETURN DISTINCT n.id`,
    ];
    const results = await Promise.all(
      legs.map((leg) => this.q<{ id: string }>(`GRAPH cg_graph
${leg}`, { id }).catch(() => []))
    );
    const out = new Set<string>();
    for (const rows of results) for (const r of rows) out.add(r.id);
    out.delete(id);
    return [...out];
  }

  /**
   * Directed reachability closure (node ids) from an anchor over the given
   * edge kinds — hierarchy walks (extends/implements up or down) and the
   * caller-side test-coverage closure. Anchored-first, single query.
   */
  async gqlDirectedClosureIds(
    id: string,
    direction: 'outgoing' | 'incoming',
    kinds: EdgeKind[],
    maxDepth: number
  ): Promise<string[]> {
    const pat =
      direction === 'outgoing'
        ? `(a:Symbol WHERE a.id = @id)-[e:Ref WHERE e.kind IN UNNEST(@kinds)]->{1,${intLit(maxDepth)}}(n:Symbol)`
        : `(a:Symbol WHERE a.id = @id)<-[e:Ref WHERE e.kind IN UNNEST(@kinds)]-{1,${intLit(maxDepth)}}(n:Symbol)`;
    const rows = await this.q<{ id: string }>(
      `GRAPH cg_graph MATCH ANY ${pat} RETURN DISTINCT n.id`,
      { id, kinds }
    );
    return rows.map((r) => r.id);
  }

  /**
   * For each given node: its extends/implements supertargets, and for each
   * such supertype how many implementers it has graph-wide — one relational
   * join replacing the render stage's per-node polymorphism probes.
   */
  async gqlSupertypeImplCounts(
    ids: string[]
  ): Promise<Array<{ node: string; supertype: string; implementers: number }>> {
    if (ids.length === 0) return [];
    return this.q<{ node: string; supertype: string; implementers: number }>(
      `SELECT e.id AS node, e.target AS supertype,
              (SELECT COUNT(*) FROM edges i
                WHERE i.target = e.target AND i.kind IN ('implements','extends')) AS implementers
       FROM edges e
       WHERE e.id IN UNNEST(@ids) AND e.kind IN ('implements','extends')`,
      { ids }
    );
  }

  /** Graph-wide implementer/extender counts OF the given nodes (as
   *  supertypes) — the definesPolymorphicSupertype probe, batched. */
  async gqlImplementerCounts(ids: string[]): Promise<Map<string, number>> {
    if (ids.length === 0) return new Map();
    const rows = await this.q<{ node: string; c: number }>(
      `SELECT target AS node, COUNT(*) AS c FROM edges
       WHERE target IN UNNEST(@ids) AND kind IN ('implements','extends')
       GROUP BY target`,
      { ids }
    );
    return new Map(rows.map((r) => [r.node, r.c]));
  }

  /** Synthesized edges incident to the given node set, with endpoint names —
   *  one scan replacing per-node caller/callee probes in the synth-links
   *  section. */
  async gqlSynthEdges(
    ids: string[],
    limit = 64
  ): Promise<Array<Edge & { sourceName: string; targetName: string }>> {
    if (ids.length === 0) return [];
    const rows = await this.q<SpannerEdgeRow & { source_name: string; target_name: string }>(
      `SELECT e.id AS source, e.target, e.kind, e.line, e.col, e.provenance, e.metadata,
              src.name AS source_name, tgt.name AS target_name
       FROM edges e
       JOIN nodes src ON src.id = e.id
       JOIN nodes tgt ON tgt.id = e.target
       WHERE e.provenance = 'heuristic'
         AND (e.id IN UNNEST(@ids) OR e.target IN UNNEST(@ids))
         -- Same edge kinds getCallers/getCallees expose: the client-side
         -- scan this replaces only ever saw caller/callee edges, so widening
         -- here would surface links the original never reported.
         AND e.kind IN ('calls', 'references', 'imports', 'instantiates')
       ORDER BY e.id, e.kind, e.target LIMIT ${intLit(limit)}`,
      { ids }
    );
    return rows.map((r) => ({
      ...rowToEdge(r),
      sourceName: r.source_name,
      targetName: r.target_name,
    }));
  }

  /** Which of the given nodes touch at least one synthesized edge — one
   *  relational scan replacing per-node caller/callee probes. */
  async gqlHeuristicTouchIds(ids: string[]): Promise<Set<string>> {
    if (ids.length === 0) return new Set();
    const rows = await this.q<{ nid: string }>(
      `SELECT DISTINCT CASE WHEN e.id IN UNNEST(@ids) THEN e.id ELSE e.target END AS nid
       FROM edges e
       WHERE (e.id IN UNNEST(@ids) OR e.target IN UNNEST(@ids))
         AND e.provenance = 'heuristic'
         AND e.kind IN ('calls', 'references', 'imports', 'instantiates')`,
      { ids }
    );
    return new Set(rows.map((r) => r.nid));
  }

  /** Delete refs a resolution pass consumed (they resolved into edges). */
  async deleteRefsByIds(refIds: string[]): Promise<void> {
    if (refIds.length === 0) return;
    await this.batchWrite(
      refIds.map((id) => this.group((g) => g.deleteRows('unresolved_refs', [id])))
    );
  }

  /**
   * Park refs a pass attempted but couldn't match, so a later sync can retry
   * them when new symbols appear (#1240). `name_tail` mirrors SQLite: the
   * last segment of the dotted reference name, set at park time.
   */
  async markRefsFailedByIds(refs: Array<{ refId: string; referenceName: string }>): Promise<void> {
    if (refs.length === 0) return;
    await this.batchWrite(
      refs.map(({ refId, referenceName }) =>
        this.group((g) =>
          g.update('unresolved_refs', {
            ref_id: refId,
            status: 'failed',
            name_tail: clampIndexedString(referenceName.split('.').pop() ?? referenceName),
          })
        )
      )
    );
  }
}

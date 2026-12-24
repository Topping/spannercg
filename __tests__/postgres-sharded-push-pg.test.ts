/**
 * PostgreSQL Parity Port of `__tests__/spanner-shard-omni.test.ts` AND
 * `__tests__/spanner-push-auto-omni.test.ts`
 * (`__tests__/postgres-sharded-push-pg.test.ts`).
 *
 * Verifies concurrent sharded & multi-process forked-worker graph pushes
 * against a shared PostgreSQL 18+ repo schema under the non-superuser
 * `pgEnv.appUrl` role with `egress-guard.cjs` enforced across parent and
 * forked worker processes:
 *   1. Concurrent multi-caller `SpannerStore.create` DDL bootstrap on the same
 *      PostgreSQL repo schema (`pg_advisory_xact_lock` serialization, zero
 *      catalog `23505` races).
 *   2. Cross-shard `edges.target` cyclic forward references commit cleanly
 *      in any shard completion order without `23503` FK violations.
 *   3. Overlapping `name_segment_vocab` writes across concurrent shards &
 *      forked OS worker processes commit without `40P01` deadlocks.
 *   4. 100% natural-key graph parity (`dumpGraphForVerification`) across
 *      multi-shard push, multi-process forked push, single-process push, and
 *      local SQLite — across initial push, converged no-op re-run, cross-shard
 *      incremental rename, transient worker crash/respawn (`SPANNERCG_TEST_WORKER_FAIL=1`),
 *      and permanent worker crash self-heal (`SPANNERCG_TEST_WORKER_FAIL=all`).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CodeGraph } from '../src/index';
import { comparePgCCollation } from '../src/backends/postgres/postgres-graph-store';
import type { QueryBuilder } from '../src/db/queries';
import { pushGraphToSpanner, shardOfPath } from '../src/db/spanner-push';
import { pushGraphToSpannerAuto } from '../src/db/spanner-push-auto';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { createDatabase } from '../src/db/sqlite-adapter';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import { describePg, requirePg, type PgTestEnvironment } from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

const RUN = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
const SHARDS = 4;

const AUTO_ENV_KEYS = [
  'SPANNERCG_PUSH_ROWS_PER_WORKER',
  'SPANNERCG_SPLIT_EVERY',
  'SPANNERCG_TEST_WORKER_FAIL',
  'GOOGLE_APPLICATION_CREDENTIALS',
  'NODE_OPTIONS',
  'SPANNERCG_EGRESS_LOG',
] as const;

function dumpLocalSqliteGraph(dbPath: string): { nodes: string[]; edges: string[] } {
  const { db } = createDatabase(dbPath, { readOnly: true });
  try {
    const nodeRows = db
      .prepare(
        `SELECT kind, name, file_path, start_line, end_line
         FROM nodes`
      )
      .all() as Array<{
      kind: string;
      name: string;
      file_path: string;
      start_line: number;
      end_line: number;
    }>;
    nodeRows.sort(
      (a, b) =>
        comparePgCCollation(a.file_path, b.file_path) ||
        Number(a.start_line) - Number(b.start_line) ||
        comparePgCCollation(a.kind, b.kind) ||
        comparePgCCollation(a.name, b.name)
    );

    const edgeRows = db
      .prepare(
        `SELECT (s.file_path || ':' || s.name) AS src,
                (t.file_path || ':' || t.name) AS tgt,
                e.kind AS kind,
                e.line AS line,
                COALESCE(e.provenance, '') AS prov
         FROM edges e
         JOIN nodes s ON s.id = e.source
         JOIN nodes t ON t.id = e.target`
      )
      .all() as Array<{
      src: string;
      tgt: string;
      kind: string;
      line: number | null;
      prov: string;
    }>;
    edgeRows.sort(
      (a, b) =>
        comparePgCCollation(a.src, b.src) ||
        comparePgCCollation(a.tgt, b.tgt) ||
        comparePgCCollation(a.kind, b.kind) ||
        (a.line == null ? (b.line == null ? 0 : -1) : b.line == null ? 1 : Number(a.line) - Number(b.line)) ||
        comparePgCCollation(a.prov, b.prov)
    );

    return {
      nodes: nodeRows.map((r) =>
        JSON.stringify({
          kind: r.kind,
          name: r.name,
          file_path: r.file_path,
          start_line: Number(r.start_line),
          end_line: Number(r.end_line),
        })
      ),
      edges: edgeRows.map((r) =>
        JSON.stringify({
          src: r.src,
          tgt: r.tgt,
          kind: r.kind,
          line: r.line == null ? null : Number(r.line),
          prov: r.prov,
        })
      ),
    };
  } finally {
    (db as unknown as { close(): void }).close();
  }
}

describePg('sharded & dynamic multi-process forked push against live PostgreSQL', () => {
  let pgEnv!: PgTestEnvironment;
  const createdSchemas = new Set<string>();

  function graphCfg(suffix: string): SpannerStoreOptions {
    const database = `cg-shard-${suffix}-${RUN}`
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .slice(0, 62);
    createdSchemas.add(database);
    return {
      backend: 'postgres',
      gcpProjectId: 'postgres',
      instance: 'postgres',
      database,
      postgresUrl: pgEnv.appUrl,
    };
  }

  beforeAll(async () => {
    pgEnv = await requirePg();
    await initGrammars();
    await loadAllGrammars();
  }, 120_000);

  afterAll(async () => {
    if (!pgEnv) return;
    for (const db of createdSchemas) {
      const s = SpannerStore.open({
        backend: 'postgres',
        gcpProjectId: 'postgres',
        instance: 'postgres',
        database: db,
        postgresUrl: pgEnv.appUrl,
      });
      await s.dropDatabase().catch(() => undefined);
      await s.close().catch(() => undefined);
    }
    await pgEnv.stop();
  }, 90_000);

  it('concurrent disjoint shards: concurrent DDL bootstrap, cyclic cross-shard edges.target forward refs, overlapping name_segment_vocab writes without 40P01, and 100% natural-key parity with single push & local SQLite', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-shard-it-'));
    const cfgSharded = graphCfg('sharded');
    const cfgSingle = graphCfg('single');

    // 12 files in a cyclic cross-file import ring (`a0 -> a1 -> ... -> a11 -> a0`)
    // so shards write forward `edges.target` references across every shard boundary,
    // AND every file defines functions with overlapping camelCase/snake_case vocab
    // segments (`shared`, `order`, `process`, `validate`, `audit`) to stress
    // concurrent `name_segment_vocab` UNNEST upserts.
    const FILES = 12;
    for (let i = 0; i < FILES; i++) {
      const nextIdx = (i + 1) % FILES;
      fs.writeFileSync(
        path.join(dir, `a${i}.ts`),
        `import { f${nextIdx} } from './a${nextIdx}';\n` +
          `export function f${i}(): string {\n  return f${nextIdx}();\n}\n` +
          `export function processSharedOrderStep${i}(x: string): string {\n  return validateSharedOrderBatch${i}(x);\n}\n` +
          `export function validateSharedOrderBatch${i}(x: string): string {\n  return audit_shared_order_entry_${i}(x);\n}\n` +
          `export function audit_shared_order_entry_${i}(x: string): string {\n  return x;\n}\n`
      );
    }

    const prevSplit = process.env.SPANNERCG_SPLIT_EVERY;
    process.env.SPANNERCG_SPLIT_EVERY = '0';
    const cg = await CodeGraph.init(dir, { index: false });
    const dbPath = path.join(dir, '.spannercg', 'spannercg.db');
    let shardedStores: SpannerStore[] = [];
    let singleStore: SpannerStore | null = null;
    try {
      await cg.indexAll();
      const queries = (cg as unknown as { queries: QueryBuilder }).queries;
      const raw = (queries as unknown as { db: Parameters<typeof pushGraphToSpanner>[0]['raw'] })
        .db;

      // Concurrent DDL bootstrap: all `SHARDS` race `SpannerStore.create` on the SAME schema!
      shardedStores = await Promise.all(
        Array.from({ length: SHARDS }, () => SpannerStore.create(cfgSharded))
      );
      singleStore = await SpannerStore.create(cfgSingle);

      const localPaths = queries.getAllFiles().map((f) => f.path);
      const expectPerShard = Array.from({ length: SHARDS }, (_, i) =>
        localPaths.filter((p) => shardOfPath(p, SHARDS) === i).length
      );
      expect(expectPerShard.reduce((a, b) => a + b, 0)).toBe(FILES);

      // Verify cross-shard edge pairs actually span distinct shards
      const nonEmptyShards = expectPerShard.filter((n) => n > 0).length;
      expect(nonEmptyShards).toBeGreaterThanOrEqual(2);

      // Fresh push: all shards CONCURRENTLY against the shared PostgreSQL schema,
      // plus a single-process baseline push for 3-way natural-key verification.
      const [results] = await Promise.all([
        Promise.all(
          Array.from({ length: SHARDS }, (_, i) =>
            pushGraphToSpanner({
              raw,
              queries,
              store: shardedStores[i]!,
              projectRoot: dir,
              shard: { index: i, count: SHARDS },
            })
          )
        ),
        pushGraphToSpanner({
          raw,
          queries,
          store: singleStore,
          projectRoot: dir,
        }),
      ]);
      results.forEach((r, i) => expect(r.filesPushed).toBe(expectPerShard[i]));

      const localStats = await cg.getStats();
      const remoteCounts = await shardedStores[0]!.getNodeAndEdgeCount();
      expect(remoteCounts.nodes).toBe(localStats.nodeCount);
      expect(remoteCounts.edges).toBe(localStats.edgeCount);

      // 100% natural-key parity across sharded PostgreSQL, single-process PostgreSQL, and local SQLite!
      const sqliteDump1 = dumpLocalSqliteGraph(dbPath);
      const shardedDump1 = await shardedStores[0]!.dumpGraphForVerification();
      const singleDump1 = await singleStore.dumpGraphForVerification();
      expect(shardedDump1).toEqual(singleDump1);
      expect(shardedDump1).toEqual(sqliteDump1);

      // Overlapping `name_segment_vocab` counts match single-process push 1:1
      const shardedSegs = await shardedStores[0]!.getSegmentNameCounts([
        'shared',
        'order',
        'process',
        'validate',
        'audit',
      ]);
      const singleSegs = await singleStore.getSegmentNameCounts([
        'shared',
        'order',
        'process',
        'validate',
        'audit',
      ]);
      expect(shardedSegs).toEqual(singleSegs);
      expect(shardedSegs.get('shared')).toBe(FILES * 3);
      expect(shardedSegs.get('order')).toBe(FILES * 3);

      // Re-run: every shard sees a converged remote -> zero writes
      const rerun = await Promise.all(
        Array.from({ length: SHARDS }, (_, i) =>
          pushGraphToSpanner({
            raw,
            queries,
            store: shardedStores[i]!,
            projectRoot: dir,
            shard: { index: i, count: SHARDS },
          })
        )
      );
      rerun.forEach((r) => {
        expect(r.filesPushed).toBe(0);
        expect(r.unchanged).toBe(FILES);
      });

      // Incremental cross-file rename: `f4 -> f4renamed` (`a4.ts` + importer `a3.ts`)
      fs.writeFileSync(
        path.join(dir, 'a4.ts'),
        `import { f5 } from './a5';\n` +
          `export function f4renamed(): string {\n  return f5();\n}\n` +
          `export function processSharedOrderStep4(x: string): string {\n  return validateSharedOrderBatch4(x);\n}\n` +
          `export function validateSharedOrderBatch4(x: string): string {\n  return audit_shared_order_entry_4(x);\n}\n` +
          `export function audit_shared_order_entry_4(x: string): string {\n  return x;\n}\n`
      );
      fs.writeFileSync(
        path.join(dir, 'a3.ts'),
        `import { f4renamed } from './a4';\n` +
          `export function f3(): string {\n  return f4renamed();\n}\n` +
          `export function processSharedOrderStep3(x: string): string {\n  return validateSharedOrderBatch3(x);\n}\n` +
          `export function validateSharedOrderBatch3(x: string): string {\n  return audit_shared_order_entry_3(x);\n}\n` +
          `export function audit_shared_order_entry_3(x: string): string {\n  return x;\n}\n`
      );
      await cg.sync();

      const inc = await Promise.all(
        Array.from({ length: SHARDS }, (_, i) =>
          pushGraphToSpanner({
            raw,
            queries,
            store: shardedStores[i]!,
            projectRoot: dir,
            shard: { index: i, count: SHARDS },
          })
        )
      );
      const changedPaths = ['a3.ts', 'a4.ts'];
      for (let i = 0; i < SHARDS; i++) {
        const mine = changedPaths.filter((p) => shardOfPath(p, SHARDS) === i).length;
        expect(inc[i]!.filesPushed).toBeGreaterThanOrEqual(mine);
      }
      expect(inc.reduce((a, r) => a + r.filesPushed, 0)).toBeGreaterThanOrEqual(
        changedPaths.length
      );

      const localStats2 = await cg.getStats();
      const remoteCounts2 = await shardedStores[0]!.getNodeAndEdgeCount();
      expect(remoteCounts2.nodes).toBe(localStats2.nodeCount);
      expect(remoteCounts2.edges).toBe(localStats2.edgeCount);
      expect((await shardedStores[0]!.getNodesByName('f4renamed')).length).toBe(1);
      expect(await shardedStores[0]!.getNodesByName('f4')).toEqual([]);

      const sqliteDump2 = dumpLocalSqliteGraph(dbPath);
      const shardedDump2 = await shardedStores[0]!.dumpGraphForVerification();
      expect(shardedDump2).toEqual(sqliteDump2);
    } finally {
      if (prevSplit === undefined) delete process.env.SPANNERCG_SPLIT_EVERY;
      else process.env.SPANNERCG_SPLIT_EVERY = prevSplit;
      for (const s of [...shardedStores, singleStore]) {
        await s?.close().catch(() => undefined);
      }
      cg.destroy();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 180_000);

  it('dynamic multi-process push (pushGraphToSpannerAuto): forks real worker processes, converges 1:1 to SQLite oracle, and survives transient + permanent worker crashes', async () => {
    const workerBuilt = fs.existsSync(
      path.resolve(__dirname, '..', 'dist', 'db', 'spanner-push-worker.js')
    );
    expect(workerBuilt, 'dist worker missing — run `npm run build` before this suite').toBe(true);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-auto-it-'));
    const egressLog = path.join(dir, 'worker-egress.jsonl');
    const cfg = graphCfg('auto-main');
    const cfgD = graphCfg('auto-transient');
    const cfgE = graphCfg('auto-perm');

    const saved = Object.fromEntries(AUTO_ENV_KEYS.map((k) => [k, process.env[k]]));
    process.env.SPANNERCG_PUSH_ROWS_PER_WORKER = '50';
    process.env.SPANNERCG_SPLIT_EVERY = '0';
    process.env.GOOGLE_APPLICATION_CREDENTIALS = '/nonexistent/spannercg-pg-no-adc.json';
    if (isLoopback(pgEnv.host)) {
      const existingOpts = process.env.NODE_OPTIONS ? `${process.env.NODE_OPTIONS} ` : '';
      process.env.NODE_OPTIONS = `${existingOpts}--require ${EGRESS_GUARD}`;
      process.env.SPANNERCG_EGRESS_LOG = egressLog;
    }

    const FILES = 12;
    for (let i = 0; i < FILES; i++) {
      const nextIdx = (i + 1) % FILES;
      fs.writeFileSync(
        path.join(dir, `a${i}.ts`),
        `import { f${nextIdx} } from './a${nextIdx}';\n` +
          `export function f${i}(): string {\n  return f${nextIdx}();\n}\n` +
          `export function handleSharedOrderWorker${i}(v: string): string {\n  return v;\n}\n`
      );
    }

    const cg = await CodeGraph.init(dir, { index: false });
    const dbPath = path.join(dir, '.spannercg', 'spannercg.db');
    let store: SpannerStore | null = null;
    let storeD: SpannerStore | null = null;
    let storeE: SpannerStore | null = null;
    try {
      await cg.indexAll();
      store = await SpannerStore.create(cfg);

      // (a) Fresh push: enough rows to cross `SPANNERCG_PUSH_ROWS_PER_WORKER=50`
      //     -> forks REAL child OS worker processes writing concurrently to PostgreSQL.
      const fresh = await pushGraphToSpannerAuto({
        dbPath,
        projectRoot: dir,
        spanner: cfg,
        storeSource: true,
      });
      expect(fresh.workersUsed).toBeGreaterThanOrEqual(2);
      expect(fresh.filesPushed).toBe(FILES);
      expect(fresh.rowsPlanned).toBeGreaterThan(50);

      const local1 = await cg.getStats();
      const remote1 = await store.getNodeAndEdgeCount();
      expect(remote1.nodes).toBe(local1.nodeCount);
      expect(remote1.edges).toBe(local1.edgeCount);
      expect(await store.dumpGraphForVerification()).toEqual(dumpLocalSqliteGraph(dbPath));
      expect((await store.getFileContents(['a0.ts', 'a11.ts'])).size).toBe(2);

      // (b) Re-run on converged PostgreSQL schema -> zero work, zero forks.
      const rerun = await pushGraphToSpannerAuto({
        dbPath,
        projectRoot: dir,
        spanner: cfg,
        storeSource: true,
      });
      expect(rerun.filesPushed).toBe(0);
      expect(rerun.workersUsed).toBe(1);

      // (c) Incremental 2-file rename (`f5 -> f5renamed`): below threshold -> in-process
      //     path, restores cross-file incoming edges and updates stored file_contents.
      fs.writeFileSync(
        path.join(dir, 'a5.ts'),
        `import { f6 } from './a6';\n` +
          `export function f5renamed(): string {\n  return f6();\n}\n` +
          `export function handleSharedOrderWorker5(v: string): string {\n  return v;\n}\n`
      );
      fs.writeFileSync(
        path.join(dir, 'a4.ts'),
        `import { f5renamed } from './a5';\n` +
          `export function f4(): string {\n  return f5renamed();\n}\n` +
          `export function handleSharedOrderWorker4(v: string): string {\n  return v;\n}\n`
      );
      await cg.sync();

      const inc = await pushGraphToSpannerAuto({
        dbPath,
        projectRoot: dir,
        spanner: cfg,
        storeSource: true,
      });
      expect(inc.filesPushed).toBeGreaterThanOrEqual(2);
      expect(inc.workersUsed).toBe(1);

      const local2 = await cg.getStats();
      const remote2 = await store.getNodeAndEdgeCount();
      expect(remote2.nodes).toBe(local2.nodeCount);
      expect(remote2.edges).toBe(local2.edgeCount);
      expect((await store.getNodesByName('f5renamed')).length).toBe(1);
      expect(await store.getNodesByName('f5')).toEqual([]);
      expect((await store.getFileContents(['a5.ts'])).get('a5.ts')).toContain('f5renamed');
      expect(await store.dumpGraphForVerification()).toEqual(dumpLocalSqliteGraph(dbPath));

      // (d) TRANSIENT worker failure (`SPANNERCG_TEST_WORKER_FAIL=1`): worker 1 dies
      //     on its first bucket, bucket re-queues, replacement worker spawns, and the
      //     push succeeds in ONE call with 100% natural-key parity!
      storeD = await SpannerStore.create(cfgD);
      process.env.SPANNERCG_TEST_WORKER_FAIL = '1';
      const recovered = await pushGraphToSpannerAuto({
        dbPath,
        projectRoot: dir,
        spanner: cfgD,
        storeSource: true,
      });
      delete process.env.SPANNERCG_TEST_WORKER_FAIL;
      expect(recovered.workersRespawned).toBeGreaterThanOrEqual(1);
      expect(recovered.filesPushed).toBe(FILES);
      const remote3 = await storeD.getNodeAndEdgeCount();
      expect(remote3.nodes).toBe(local2.nodeCount);
      expect(remote3.edges).toBe(local2.edgeCount);
      expect(await storeD.dumpGraphForVerification()).toEqual(dumpLocalSqliteGraph(dbPath));
      const afterRecovery = await pushGraphToSpannerAuto({
        dbPath,
        projectRoot: dir,
        spanner: cfgD,
        storeSource: true,
      });
      expect(afterRecovery.filesPushed).toBe(0);

      // (e) PERMANENT worker failure (`SPANNERCG_TEST_WORKER_FAIL=all`): exhausts
      //     respawn budget and rejects; clean re-run self-heals 1:1 to SQLite oracle!
      storeE = await SpannerStore.create(cfgE);
      process.env.SPANNERCG_TEST_WORKER_FAIL = 'all';
      await expect(
        pushGraphToSpannerAuto({
          dbPath,
          projectRoot: dir,
          spanner: cfgE,
          storeSource: true,
        })
      ).rejects.toThrow(/respawn budget is exhausted/);
      delete process.env.SPANNERCG_TEST_WORKER_FAIL;

      const heal = await pushGraphToSpannerAuto({
        dbPath,
        projectRoot: dir,
        spanner: cfgE,
        storeSource: true,
      });
      expect(heal.workersUsed).toBeGreaterThanOrEqual(2);
      expect(heal.workersRespawned).toBe(0);
      const remote4 = await storeE.getNodeAndEdgeCount();
      expect(remote4.nodes).toBe(local2.nodeCount);
      expect(remote4.edges).toBe(local2.edgeCount);
      expect(await storeE.dumpGraphForVerification()).toEqual(dumpLocalSqliteGraph(dbPath));
      const final = await pushGraphToSpannerAuto({
        dbPath,
        projectRoot: dir,
        spanner: cfgE,
        storeSource: true,
      });
      expect(final.filesPushed).toBe(0);
      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      for (const k of AUTO_ENV_KEYS) {
        if (saved[k] === undefined) delete process.env[k];
        else process.env[k] = saved[k];
      }
      for (const s of [store, storeD, storeE]) {
        await s?.close().catch(() => undefined);
      }
      cg.destroy();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 300_000);
});

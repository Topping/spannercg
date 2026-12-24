/**
 * Phase 1B Real-PostgreSQL Graph Store Integration & Parity Suite
 * (`__tests__/postgres-graph-store-pg.test.ts`).
 *
 * Exercises `PostgresGraphStore` via `SpannerStore.open` / `SpannerStore.create`
 * (`backend: 'postgres'`) against a LIVE PostgreSQL 18+ server under the
 * least-privilege non-superuser `appUrl` role with `egress-guard.cjs` preloaded:
 *   1. Concurrent `Promise.all` DDL bootstrap + non-superuser `SAVEPOINT` `pg_trgm` safety.
 *   2. Columnar `UNNEST` `storeFileBundles`, retry idempotency, intra-batch duplicate
 *      PK deduplication (`SQLSTATE 21000` proof), `\u0000` NUL stripping, 4,000-byte
 *      ASCII & multi-byte CJK `qualified_name`, `putFileContents` / `getFileContents`,
 *      and `deleteFiles` cascade + stale cross-file edge cleanup.
 *   3. Canonical edge ordering (`compareEdgesCanonical`: `'type:' < 'type_alias:'`
 *      under `COLLATE "C"` + numeric `line_key, col_key`) and exact JS runtime types.
 *   4. Graph traversal (`gqlNeighborhoodIdsMulti`, `gqlNeighborhoodIds`,
 *      `gqlImplementerCounts`, `gqlDirectedClosureIds`, `gqlFlowWitnesses*`, etc.)
 *      and analytics/vocabulary/unresolved-ref pagination.
 *   5. Full-text & substring search via default `SearchShim` AND server-side
 *      `SPANNERCG_NO_SEARCH_SHIM=1` (`search_tsv` `ts_rank_cd` + escaped `ILIKE`
 *      with `%`, `_`, and trailing `\` query literals).
 *   6. Concurrent `casMetadata` / `writer_epoch` fencing & `stampMetadataAtomic`.
 *   7. Shared `pg.Pool` lifecycle (`close()` vs `dropDatabase()` sibling isolation).
 *   8. End-to-end `openOrCreateSpannerStore` + `pushGraphToSpanner` +
 *      `hydrateScratchFromRemote` round-trip parity with local `SqliteStore`.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import CodeGraph from '../src/index';
import { comparePgCCollation } from '../src/backends/postgres/postgres-graph-store';
import { closeAllPostgresPools, getActivePostgresPoolCount } from '../src/backends/postgres/pg-pool';
import { compareEdgesCanonical } from '../src/db/driver';
import { QueryBuilder } from '../src/db/queries';
import { hydrateScratchFromRemote, hydrateDirtyFilesForPush } from '../src/db/spanner-hydrate';
import { openOrCreateSpannerStore, pushGraphToSpanner } from '../src/db/spanner-push';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { createDatabase } from '../src/db/sqlite-adapter';
import { SqliteStore } from '../src/db/sqlite-store';
import { GraphTraverser } from '../src/graph/traversal';
import type { Edge, FileRecord, Node, UnresolvedReference } from '../src/types';
import {
  createScopedPgPool,
  describePg,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const RUN_TAG = `${process.pid % 10000}-${Date.now().toString(36).slice(-5)}`;

describePg('Phase 1B PostgresGraphStore & SpannerStore seam integration against real PostgreSQL', () => {
  let pgEnv: PgTestEnvironment;
  const createdSchemas = new Set<string>();

  function pgCfg(schemaSuffix: string): SpannerStoreOptions {
    const database = `cg-p1b-${schemaSuffix}-${RUN_TAG}`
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
  });

  afterAll(async () => {
    for (const schema of createdSchemas) {
      const cleanup = SpannerStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: schema,
        postgresUrl: pgEnv.appUrl,
      });
      await cleanup.dropDatabase().catch(() => undefined);
      await cleanup.close().catch(() => undefined);
    }
    await closeAllPostgresPools();
  });

  it('serializes concurrent Promise.all SpannerStore.create calls on the same schema without catalog races, survives non-superuser pg_trgm SAVEPOINT rollback, and creates idx_nodes_name_trgm when pg_trgm is installed', async () => {
    const cfg = pgCfg('ddl-race');

    // Only in isolated ephemeral pg_ctl mode, temporarily drop `pg_trgm` (without
    // CASCADE) so non-superuser `appUrl` genuinely hits `42501` on
    // `CREATE EXTENSION IF NOT EXISTS pg_trgm` inside `SAVEPOINT sp_trgm`.
    let droppedTrgm = false;
    if (
      pgEnv.mode === 'ephemeral' &&
      pgEnv.canManageRoles &&
      pgEnv.adminUrl !== pgEnv.appUrl
    ) {
      const adminPool = createScopedPgPool(pgEnv.adminUrl, { max: 1 });
      try {
        await adminPool.query('DROP EXTENSION IF EXISTS pg_trgm');
        droppedTrgm = true;
      } finally {
        await adminPool.end();
      }
    }

    try {
      const stores = await Promise.all(
        Array.from({ length: 8 }, () => SpannerStore.create(cfg))
      );
      try {
        for (const st of stores) {
          expect(await st.getMetadata('schema_version')).toBeNull();
          expect(await st.getNodeAndEdgeCount()).toEqual({ nodes: 0, edges: 0 });
        }
        expect(await stores[0]!.addSplitPoints('nodes', [['n1'], ['n2']])).toBe(0);
      } finally {
        await Promise.all(stores.map((s) => s.close()));
      }
    } finally {
      if (droppedTrgm) {
        const adminPool = createScopedPgPool(pgEnv.adminUrl, { max: 1 });
        try {
          await adminPool.query('CREATE EXTENSION IF NOT EXISTS pg_trgm').catch(() => undefined);
        } finally {
          await adminPool.end();
        }
      }
    }

    // With `pg_trgm` available, creating a graph schema also provisions `idx_nodes_name_trgm`!
    const trgmCfg = pgCfg('trgm-idx');
    const trgmStore = await SpannerStore.create(trgmCfg);
    const checkPool = createScopedPgPool(pgEnv.appUrl, { max: 1 });
    try {
      const extRes = await checkPool.query<{ one: number }>(
        "SELECT 1 AS one FROM pg_extension WHERE extname = 'pg_trgm' LIMIT 1"
      );
      if (extRes.rows.length > 0) {
        const idxRes = await checkPool.query<{ indexname: string }>(
          `SELECT indexname FROM pg_indexes
           WHERE schemaname = $1
             AND tablename = 'nodes'
             AND indexname IN ('idx_nodes_name_trgm', 'idx_nodes_qname_trgm')
           ORDER BY indexname ASC`,
          [trgmCfg.database]
        );
        expect(idxRes.rows.map((r) => r.indexname)).toEqual([
          'idx_nodes_name_trgm',
          'idx_nodes_qname_trgm',
        ]);
      }
    } finally {
      await checkPool.end();
      await trgmStore.close();
    }
  });

  it('handles columnar UNNEST storeFileBundles, retry idempotency, intra-batch duplicate PK dedup, NUL stripping, 4000-byte ASCII & CJK qualified_name, stored file_contents, and deleteFiles cascade', async () => {
    const cfg = pgCfg('bundles');
    const store = await SpannerStore.create(cfg);

    try {
      const longAsciiQName = `pkg.mod.${'A'.repeat(3992)}`; // exactly 4,000 bytes
      const overlongCjkQName = `命名::${'漢'.repeat(1500)}`; // 4,508 UTF-8 bytes -> clamped cleanly <= 4,000 bytes

      const nodeA1: Node = {
        id: 'fn:alpha',
        kind: 'function',
        name: 'alpha\u0000Clean',
        qualifiedName: longAsciiQName,
        filePath: 'src/alpha.ts',
        language: 'typescript',
        startLine: 10,
        endLine: 25,
        startColumn: 2,
        endColumn: 4,
        docstring: 'First\u0000 version',
        signature: 'function alphaClean(): string',
        visibility: 'public',
        isExported: true,
        isAsync: false,
        isStatic: false,
        isAbstract: false,
        decorators: ['@trace\u0000'],
        typeParameters: ['T'],
        returnType: 'string\u0000',
        updatedAt: 1700000001,
      };
      // Duplicate node PK within the same batch (updated docstring + lines — last write wins, zero SQLSTATE 21000)
      const nodeA1Updated: Node = {
        ...nodeA1,
        endLine: 30,
        docstring: 'Deduplicated\u0000 winner',
        isAsync: true,
      };

      const nodeCjk: Node = {
        id: 'cls:cjk',
        kind: 'class',
        name: 'PaymentGateway',
        qualifiedName: overlongCjkQName,
        filePath: 'src/alpha.ts',
        language: 'typescript',
        startLine: 35,
        endLine: 80,
        startColumn: 0,
        endColumn: 1,
        isExported: true,
        updatedAt: 1700000002,
      };

      const nodeBeta: Node = {
        id: 'fn:beta',
        kind: 'function',
        name: 'betaCaller',
        qualifiedName: 'src/beta.betaCaller',
        filePath: 'src/beta.ts',
        language: 'typescript',
        startLine: 1,
        endLine: 12,
        startColumn: 0,
        endColumn: 1,
        isExported: true,
        updatedAt: 1700000003,
      };

      // Duplicate edge PK within the same batch (first edge wins, zero SQLSTATE 21000)
      const edgeDup1: Edge = {
        source: 'fn:alpha',
        target: 'cls:cjk',
        kind: 'calls',
        line: 14,
        column: 6,
        provenance: 'scip',
        metadata: { note: 'first\u0000winner' },
      };
      const edgeDup2: Edge = {
        ...edgeDup1,
        provenance: 'heuristic',
        metadata: { note: 'second-ignored' },
      };

      // Two identical unresolved refs in ONE bundle -> dupOrdinal 0 and 1 (both kept!)
      const dupRef: UnresolvedReference = {
        fromNodeId: 'fn:alpha',
        referenceName: 'ext.missing\u0000Call',
        referenceKind: 'calls',
        line: 18,
        column: 4,
        candidates: ['cand1\u0000'],
        filePath: 'src/alpha.ts',
        language: 'typescript',
      };

      const fileAlphaV1: FileRecord = {
        path: 'src/alpha.ts',
        contentHash: 'hash_alpha_old',
        language: 'typescript',
        size: 500,
        modifiedAt: 1700000000,
        indexedAt: 1700000010,
        nodeCount: 1,
      };
      const fileAlphaV2: FileRecord = {
        path: 'src/alpha.ts',
        contentHash: 'hash_alpha_v2',
        scipDocHash: 'scip_alpha_v2',
        extractorVersion: '0.1.19',
        language: 'typescript',
        size: 640,
        modifiedAt: 1700000020,
        indexedAt: 1700000030,
        nodeCount: 2,
        errors: ['minor\u0000warn'],
      };
      const fileBeta: FileRecord = {
        path: 'src/beta.ts',
        contentHash: 'hash_beta_v1',
        language: 'typescript',
        size: 210,
        modifiedAt: 1700000020,
        indexedAt: 1700000035,
        nodeCount: 1,
      };

      // Intra-batch duplicate file bundle for `src/alpha.ts` + duplicate node/edge PKs
      const bundles = [
        {
          file: fileAlphaV1,
          nodes: [nodeA1],
          edges: [edgeDup1],
          refs: [dupRef, dupRef],
        },
        {
          file: fileAlphaV2,
          nodes: [nodeA1, nodeA1Updated, nodeCjk],
          edges: [edgeDup1, edgeDup2],
          refs: [dupRef, dupRef],
        },
        {
          file: fileBeta,
          nodes: [nodeBeta],
          edges: [
            {
              source: 'fn:beta',
              target: 'fn:alpha',
              kind: 'calls',
              line: 5,
              column: 2,
              provenance: 'tree-sitter',
            },
          ],
          refs: [],
        },
      ];

      await store.storeFileBundles(bundles);
      // Idempotent retry: re-running exact same storeFileBundles succeeds with identical counts
      await store.storeFileBundles(bundles);

      expect(await store.hasAnyGraphRows()).toBe(true);
      expect(await store.scipCoverageExists()).toBe(true);
      expect(await store.getNodeAndEdgeCount()).toEqual({ nodes: 3, edges: 2 });
      // Per-call `refTupleCounts` assigns dupOrdinal 0..3 across the 4 duplicate ref occurrences (matching SpannerStore)
      expect(await store.getUnresolvedReferencesCount()).toBe(4);

      // Verify NUL byte stripping & exact runtime types on Node
      const gotAlpha = await store.getNodeById('fn:alpha');
      expect(gotAlpha).not.toBeNull();
      expect(gotAlpha!.name).toBe('alphaClean');
      expect(gotAlpha!.qualifiedName).toBe(longAsciiQName);
      expect(gotAlpha!.qualifiedName.length).toBe(4000);
      expect(gotAlpha!.endLine).toBe(30);
      expect(typeof gotAlpha!.startLine).toBe('number');
      expect(typeof gotAlpha!.updatedAt).toBe('number');
      expect(gotAlpha!.docstring).toBe('Deduplicated winner');
      expect(gotAlpha!.decorators).toEqual(['@trace']);
      expect(gotAlpha!.returnType).toBe('string');
      expect(gotAlpha!.isAsync).toBe(true);
      expect(gotAlpha!.isStatic).toBe(false);

      // Verify CJK 4000-byte clamp without splitting UTF-8 codepoints (no U+FFFD replacement char)
      const gotCjk = await store.getNodeById('cls:cjk');
      expect(gotCjk).not.toBeNull();
      expect(Buffer.byteLength(gotCjk!.qualifiedName, 'utf8')).toBeLessThanOrEqual(4000);
      expect(Buffer.byteLength(gotCjk!.qualifiedName, 'utf8')).toBeGreaterThan(3995);
      expect(gotCjk!.qualifiedName.includes('\uFFFD')).toBe(false);
      // Unset node fields map to `undefined` (and `visibility` null matches SQLite/Spanner)
      expect(gotCjk!.docstring).toBeUndefined();
      expect(gotCjk!.signature).toBeUndefined();
      expect(gotCjk!.visibility).toBeNull();
      expect(gotCjk!.isExported).toBe(true);
      expect(gotCjk!.isAsync).toBe(false);

      // Verify 4000-byte qualified_name exact lookup via both SearchShim and PG expression index
      expect((await store.getNodesByQualifiedNameExact(longAsciiQName)).map((n) => n.id)).toEqual([
        'fn:alpha',
      ]);
      const savedNoShim = process.env.SPANNERCG_NO_SEARCH_SHIM;
      process.env.SPANNERCG_NO_SEARCH_SHIM = '1';
      try {
        expect((await store.getNodesByQualifiedNameExact(longAsciiQName)).map((n) => n.id)).toEqual([
          'fn:alpha',
        ]);
        expect(
          (await store.getNodesByQualifiedNameExact(gotCjk!.qualifiedName)).map((n) => n.id)
        ).toEqual(['cls:cjk']);
      } finally {
        if (savedNoShim === undefined) delete process.env.SPANNERCG_NO_SEARCH_SHIM;
        else process.env.SPANNERCG_NO_SEARCH_SHIM = savedNoShim;
      }

      // First-seen edge won intra-batch dedup, with NUL stripped from metadata
      const alphaOut = await store.getOutgoingEdges('fn:alpha');
      expect(alphaOut).toHaveLength(1);
      expect(alphaOut[0]!.provenance).toBe('scip');
      expect(alphaOut[0]!.metadata).toEqual({ note: 'firstwinner' });

      // FileRecord round-trip + NUL stripped from errors
      const gotFileAlpha = await store.getFileByPath('src/alpha.ts');
      expect(gotFileAlpha).toEqual({
        path: 'src/alpha.ts',
        contentHash: 'hash_alpha_v2',
        scipDocHash: 'scip_alpha_v2',
        extractorVersion: '0.1.19',
        language: 'typescript',
        size: 640,
        modifiedAt: 1700000020,
        indexedAt: 1700000030,
        nodeCount: 2,
        errors: ['minorwarn'],
      });

      // putFileContents (with intra-batch duplicate path + NUL byte) & hash-verified getFileContents
      await store.putFileContents([
        { path: 'src/alpha.ts', content: 'draft', contentHash: 'hash_alpha_v2' },
        { path: 'src/alpha.ts', content: 'export\u0000 function alphaClean() {}', contentHash: 'hash_alpha_v2' },
        { path: 'src/beta.ts', content: 'stale body', contentHash: 'mismatched_hash' },
      ]);
      const contents = await store.getFileContents(['src/alpha.ts', 'src/beta.ts', 'src/missing.ts']);
      expect([...contents.entries()]).toEqual([
        ['src/alpha.ts', 'export function alphaClean() {}'],
      ]);

      // FK violation (23503) on `file_contents` MUST NOT be swallowed (only 42P01 undefined_table degrades)!
      await expect(
        store.putFileContents([
          { path: 'src/unindexed-orphan.ts', content: 'orphan', contentHash: 'h_orphan' },
        ])
      ).rejects.toMatchObject({ sqlState: '23503' });

      // Missing schema/table (42P01) on `file_contents` degrades cleanly on both read and write
      const uncreatedStore = SpannerStore.open(pgCfg('uncreated-fc'));
      try {
        expect((await uncreatedStore.getFileContents(['src/a.ts'])).size).toBe(0);
        await expect(
          uncreatedStore.putFileContents([{ path: 'src/a.ts', content: 'x', contentHash: 'hx' }])
        ).resolves.toBeUndefined();
      } finally {
        await uncreatedStore.close();
      }

      // Byte-budget chunk splitting (`SPANNERCG_PG_UNNEST_MAX_BYTES`) + concurrent overlapping-vocabulary writes
      const savedBudget = process.env.SPANNERCG_PG_UNNEST_MAX_BYTES;
      process.env.SPANNERCG_PG_UNNEST_MAX_BYTES = '2048';
      try {
        // Concurrent Promise.all workers writing reversed overlapping segment vocabularies (deadlock-free!)
        const sharedTokens = ['Payment', 'Gateway', 'Settlement', 'Ledger', 'Processor', 'Audit'];
        await Promise.all(
          Array.from({ length: 8 }, (_, w) => {
            const ordered = w % 2 === 0 ? sharedTokens : [...sharedTokens].reverse();
            const fPath = `src/conc_${w}.ts`;
            const wNodes: Node[] = ordered.map((tok, ti) => ({
              id: `conc:${w}:${ti}`,
              kind: 'class',
              name: `${tok}SharedHandler`,
              qualifiedName: `${fPath}::${tok}SharedHandler`,
              filePath: fPath,
              language: 'typescript',
              startLine: ti * 10 + 1,
              endLine: ti * 10 + 5,
              startColumn: 0,
              endColumn: 1,
              docstring: 'D'.repeat(900), // forces multiple <=2048B node chunks per worker
              updatedAt: 1700001000 + w,
            }));
            return store.storeFileBundles([
              {
                file: {
                  path: fPath,
                  contentHash: `h_conc_${w}`,
                  language: 'typescript',
                  size: 1024,
                  modifiedAt: 1,
                  indexedAt: 2,
                  nodeCount: wNodes.length,
                },
                nodes: wNodes,
                edges: [],
                refs: [],
              },
            ]);
          })
        );

        // Multi-chunk putFileContents including a single >2048B oversized body in its own 1-row chunk
        const bigBody = `// ${'X'.repeat(3500)}`;
        await store.putFileContents(
          Array.from({ length: 8 }, (_, w) => ({
            path: `src/conc_${w}.ts`,
            content: w === 3 ? bigBody : `export const worker = ${w}; // ${'Y'.repeat(700)}`,
            contentHash: `h_conc_${w}`,
          }))
        );
        const concBodies = await store.getFileContents(['src/conc_0.ts', 'src/conc_3.ts', 'src/conc_7.ts']);
        expect(concBodies.get('src/conc_3.ts')).toBe(bigBody);
        expect(concBodies.get('src/conc_7.ts')).toContain('export const worker = 7;');

        await store.deleteFiles(Array.from({ length: 8 }, (_, w) => `src/conc_${w}.ts`));
      } finally {
        if (savedBudget === undefined) delete process.env.SPANNERCG_PG_UNNEST_MAX_BYTES;
        else process.env.SPANNERCG_PG_UNNEST_MAX_BYTES = savedBudget;
      }

      // filterPathsWithRemoteNodes identifies only files holding remote nodes
      expect(
        (await store.filterPathsWithRemoteNodes(['src/alpha.ts', 'src/ghost.ts'])).sort()
      ).toEqual(['src/alpha.ts']);

      // deleteFiles('src/alpha.ts') cascades outgoing edges, cleans incoming cross-file edge
      // (`fn:beta -> fn:alpha`), deletes unresolved_refs, and cascades `file_contents`!
      await store.deleteFiles(['src/alpha.ts']);
      expect(await store.getFileByPath('src/alpha.ts')).toBeNull();
      expect(await store.getNodesByFile('src/alpha.ts')).toEqual([]);
      expect((await store.getFileContents(['src/alpha.ts'])).size).toBe(0);
      expect(await store.getUnresolvedReferencesCount()).toBe(0);
      // Incoming edge from `fn:beta` into deleted `fn:alpha` was cleaned up!
      expect(await store.getOutgoingEdges('fn:beta')).toEqual([]);
      // Surviving file `src/beta.ts` remains intact
      expect((await store.getNodesByFile('src/beta.ts')).map((n) => n.id)).toEqual(['fn:beta']);

      // Update / re-add `src/alpha.ts` with a new node & restore cross-file edge via `insertEdges`
      const nodeAlphaV3: Node = {
        id: 'fn:alpha_v3',
        kind: 'function',
        name: 'alphaV3',
        qualifiedName: 'src/alpha.alphaV3',
        filePath: 'src/alpha.ts',
        language: 'typescript',
        startLine: 1,
        endLine: 5,
        startColumn: 0,
        endColumn: 1,
        updatedAt: 1700000099,
      };
      await store.storeFileBundles([
        {
          file: { ...fileAlphaV2, contentHash: 'hash_alpha_v3', nodeCount: 1 },
          nodes: [nodeAlphaV3],
          edges: [],
          refs: [],
        },
      ]);

      await expect(
        store.insertEdges([{ source: 'fn:beta', target: 'fn:alpha_v3', kind: 'calls' }])
      ).rejects.toThrow(/no source file path/);

      const inserted = await store.insertEdges([
        {
          source: 'fn:beta',
          target: 'fn:alpha_v3',
          kind: 'calls',
          line: 6,
          column: 4,
          sourceFilePath: 'src/beta.ts',
        },
        // Duplicate in same insertEdges batch
        {
          source: 'fn:beta',
          target: 'fn:alpha_v3',
          kind: 'calls',
          line: 6,
          column: 4,
          sourceFilePath: 'src/beta.ts',
        },
      ]);
      expect(inserted).toBe(1);
      expect((await store.getIncomingEdges('fn:alpha_v3')).map((e) => e.source)).toEqual([
        'fn:beta',
      ]);
    } finally {
      await store.close();
    }
  });

  it('returns edges in exact compareEdgesCanonical byte + numeric order across all adjacency & neighbor readers', async () => {
    const cfg = pgCfg('edge-order');
    const store = await SpannerStore.create(cfg);

    try {
      const mkNode = (id: string, name: string, line: number): Node => ({
        id,
        kind: 'function',
        name,
        qualifiedName: `src/ord.${name}`,
        filePath: 'src/ord.ts',
        language: 'typescript',
        startLine: line,
        endLine: line + 1,
        startColumn: 0,
        endColumn: 1,
        updatedAt: 1,
      });

      const nodes: Node[] = [
        mkNode('hub', 'hub', 1),
        mkNode('type:Alpha', 'Alpha', 5),
        mkNode('type_alias:Beta', 'Beta', 10),
        mkNode('type:Zeta', 'Zeta', 15),
      ];

      // Deliberately shuffled insertion order testing:
      //  1. 'type:' (':' = 0x3A) < 'type_alias:' ('_' = 0x5F) under COLLATE "C"
      //  2. undefined line/col (-1) < line 2 < line 9 < line 10 (numeric vs lexicographic '10' < '9')
      //  3. kind primary sort ('calls' < 'imports' < 'references')
      //  4. dangling target ('dangling:missing') preserved by LEFT JOIN in getEdgesAndNeighbors
      const shuffledOutgoing: Edge[] = [
        { source: 'hub', target: 'type_alias:Beta', kind: 'calls', line: 2, column: 1 },
        { source: 'hub', target: 'type:Alpha', kind: 'references', line: 1, column: 1, provenance: 'heuristic' },
        { source: 'hub', target: 'type:Alpha', kind: 'calls', line: 10, column: 1, provenance: 'scip' },
        { source: 'hub', target: 'type:Alpha', kind: 'calls', line: 9, column: 8, provenance: 'tree-sitter' },
        { source: 'hub', target: 'type:Alpha', kind: 'calls', line: 9, column: 2, provenance: 'scip' },
        { source: 'hub', target: 'type:Alpha', kind: 'calls' }, // absent line/col -> (-1, -1) first!
        { source: 'hub', target: 'dangling:missing', kind: 'imports', line: 1, column: 0 },
      ];

      const shuffledIncoming: Edge[] = [
        { source: 'type_alias:Beta', target: 'hub', kind: 'calls', line: 4, column: 1 },
        { source: 'type:Zeta', target: 'hub', kind: 'calls', line: 1, column: 1 },
        { source: 'type:Alpha', target: 'hub', kind: 'calls', line: 10, column: 1 },
        { source: 'type:Alpha', target: 'hub', kind: 'calls', line: 2, column: 5 },
        { source: 'type:Alpha', target: 'hub', kind: 'calls' },
      ];

      await store.storeFileBundles([
        {
          file: {
            path: 'src/ord.ts',
            contentHash: 'h_ord',
            language: 'typescript',
            size: 100,
            modifiedAt: 1,
            indexedAt: 1,
            nodeCount: nodes.length,
          },
          nodes,
          edges: [...shuffledOutgoing, ...shuffledIncoming],
          refs: [],
        },
      ]);

      // 1. getOutgoingEdges matches compareEdgesCanonical('target')
      const outActual = await store.getOutgoingEdges('hub');
      const outExpected = [...shuffledOutgoing].sort((a, b) =>
        compareEdgesCanonical(a, b, 'target')
      );
      expect(outActual).toEqual(outExpected);
      // Absent line/col round-trip as `undefined` (never `-1` or `null`)
      expect(outActual[0]!.line).toBeUndefined();
      expect(outActual[0]!.column).toBeUndefined();
      // 'type:Alpha' sorted BEFORE 'type_alias:Beta'
      const callTargets = outActual.filter((e) => e.kind === 'calls').map((e) => e.target);
      expect(callTargets).toEqual([
        'type:Alpha',
        'type:Alpha',
        'type:Alpha',
        'type:Alpha',
        'type_alias:Beta',
      ]);

      // Filtered outgoing by kinds + provenance
      const scipCalls = await store.getOutgoingEdges('hub', ['calls'], 'scip');
      expect(scipCalls.map((e) => [e.line, e.column])).toEqual([
        [9, 2],
        [10, 1],
      ]);

      // 2. getIncomingEdges matches compareEdgesCanonical('source')
      const inActual = await store.getIncomingEdges('hub');
      const inExpected = [...shuffledIncoming].sort((a, b) =>
        compareEdgesCanonical(a, b, 'source')
      );
      expect(inActual).toEqual(inExpected);

      // 3. getEdgesForNodes & getEdgesAndNeighbors preserve canonical order + dangling edge
      const batchBoth = await store.getEdgesForNodes(['hub'], 'both');
      expect(batchBoth).toEqual([...outExpected, ...inExpected]);

      const withNeighbors = await store.getEdgesAndNeighbors(['hub'], 'both');
      expect(withNeighbors.edges).toEqual([...outExpected, ...inExpected]);
      expect(withNeighbors.nodes.has('type:Alpha')).toBe(true);
      expect(withNeighbors.nodes.has('dangling:missing')).toBe(false);

      // getNodesByIds preserves caller's requested iteration order (not PK sort order)
      const requestedOrder = ['type_alias:Beta', 'hub', 'type:Alpha'];
      const mapByIds = await store.getNodesByIds(requestedOrder);
      expect([...mapByIds.keys()]).toEqual(requestedOrder);

      // findEdgesBetweenNodes
      const between = await store.findEdgesBetweenNodes(['hub', 'type:Alpha'], ['calls']);
      expect(between).toHaveLength(7);

      // 4. Multi-anchor canonical ordering with punctuation & non-ASCII UTF-8 endpoint IDs
      const punctTargets = [
        'sym~tilde',
        'sym漢Cjk',
        'syméUtf8',
        'symaLower',
        'sym_under',
        'symUpper',
        'sym:colon',
        'sym0digit',
        'sym/slash',
        'sym-dash',
      ];
      const multiAnchors = ['hub_under', 'hub:colon', 'hub-dash'];
      const punctNodes: Node[] = [
        ...multiAnchors.map((id, i) => mkNode(id, `anchor_${i}`, 100 + i)),
        ...punctTargets.map((id, i) => mkNode(id, `target_${i}`, 200 + i)),
      ];
      const punctEdges: Edge[] = [];
      for (const anchor of multiAnchors) {
        for (const tgt of punctTargets) {
          punctEdges.push({ source: anchor, target: tgt, kind: 'references', line: 5, column: 1 });
          punctEdges.push({ source: anchor, target: tgt, kind: 'calls', line: 12, column: 1 });
          punctEdges.push({ source: anchor, target: tgt, kind: 'calls' });
          punctEdges.push({ source: tgt, target: anchor, kind: 'calls', line: 3, column: 2 });
        }
      }

      await store.storeFileBundles([
        {
          file: {
            path: 'src/ord-multi.ts',
            contentHash: 'h_ord_multi',
            language: 'typescript',
            size: 200,
            modifiedAt: 2,
            indexedAt: 2,
            nodeCount: punctNodes.length,
          },
          nodes: punctNodes,
          edges: punctEdges,
          refs: [],
        },
      ]);

      const expectedSortedAnchors = [...multiAnchors].sort(comparePgCCollation);
      const multiOut = await store.getEdgesForNodes(multiAnchors, 'outgoing');
      const seenOutAnchors = [...new Set(multiOut.map((e) => e.source))];
      expect(seenOutAnchors).toEqual(expectedSortedAnchors);
      for (const anchor of expectedSortedAnchors) {
        const slice = multiOut.filter((e) => e.source === anchor);
        const expectedSlice = [...slice].sort((a, b) => compareEdgesCanonical(a, b, 'target'));
        expect(slice).toEqual(expectedSlice);
      }

      const multiInc = await store.getEdgesForNodes(multiAnchors, 'incoming');
      const seenIncAnchors = [...new Set(multiInc.map((e) => e.target))];
      expect(seenIncAnchors).toEqual(expectedSortedAnchors);
      for (const anchor of expectedSortedAnchors) {
        const slice = multiInc.filter((e) => e.target === anchor);
        const expectedSlice = [...slice].sort((a, b) => compareEdgesCanonical(a, b, 'source'));
        expect(slice).toEqual(expectedSlice);
      }

      const multiBothNeighbors = await store.getEdgesAndNeighbors(multiAnchors, 'both');
      expect(multiBothNeighbors.edges).toEqual([...multiOut, ...multiInc]);
      for (const tgt of punctTargets) {
        expect(multiBothNeighbors.nodes.has(tgt)).toBe(true);
      }
    } finally {
      await store.close();
    }
  });

  it('matches gqlNeighborhoodIdsMulti, gqlNeighborhoodIds, gqlImplementerCounts, all GQL/analytics helpers, vocab queries, and unresolved_refs keyset pagination', async () => {
    const cfg = pgCfg('gql-analytics');
    const store = await SpannerStore.create(cfg);

    try {
      // Graph topology:
      //   nA -> nB -> nC -> nD (nD is 3 hops from nA -> excluded from 2-hop neighborhood of nA!)
      //   nE -> nB (nE is 2 hops from nA via mixed out-then-in: nA -> nB <- nE -> INCLUDED!)
      //   nC -> nA (cycle back to seed)
      //   Impl1, Impl2 --implements--> IRunner; Sub1 --extends--> BaseCls
      //   route1, route2, route3 --calls--> handler1, handler2, handler3
      const mkNode = (
        id: string,
        kind: Node['kind'],
        name: string,
        filePath: string,
        line: number
      ): Node => ({
        id,
        kind,
        name,
        qualifiedName: `${filePath}:${name}`,
        filePath,
        language: 'typescript',
        startLine: line,
        endLine: line + 2,
        startColumn: 0,
        endColumn: 1,
        updatedAt: 100,
      });

      const nodesA: Node[] = [
        mkNode('nA', 'function', 'entryAlpha', 'src/core.ts', 1),
        mkNode('nB', 'function', 'bridgeBeta', 'src/core.ts', 10),
        mkNode('nC', 'function', 'sinkGamma', 'src/core.ts', 20),
        mkNode('IRunner', 'interface', 'RunnerContract', 'src/core.ts', 30),
        mkNode('BaseCls', 'class', 'BaseEngine', 'src/core.ts', 40),
        mkNode('Impl1', 'class', 'FastRunnerEngine', 'src/core.ts', 50),
        mkNode('mRun', 'method', 'executeStep', 'src/core.ts', 55),
        mkNode('route1', 'route', 'GET /v1/pay', 'src/core.ts', 70),
        mkNode('route2', 'route', 'POST /v1/pay', 'src/core.ts', 75),
        mkNode('route3', 'route', 'DELETE /v1/pay', 'src/core.ts', 80),
      ];
      const nodesB: Node[] = [
        mkNode('nD', 'function', 'farDelta', 'src/leaf.ts', 1),
        mkNode('nE', 'function', 'peerEpsilon', 'src/leaf.ts', 10),
        mkNode('Impl2', 'class', 'BatchRunnerWorker', 'src/leaf.ts', 20),
        mkNode('Sub1', 'class', 'ChildEngine', 'src/leaf.ts', 30),
      ];

      // Add >= 20 intra-file edges in src/core.ts so getDominantFile passes the >= 20 threshold
      const extraIntraEdges: Edge[] = Array.from({ length: 20 }, (_, idx) => ({
        source: 'nA',
        target: 'nB',
        kind: 'references',
        line: 100 + idx,
        column: 1,
        provenance: 'tree-sitter',
      }));

      const edgesA: Edge[] = [
        { source: 'nA', target: 'nB', kind: 'calls', line: 2, column: 1, provenance: 'scip' },
        { source: 'nB', target: 'nC', kind: 'calls', line: 11, column: 1, provenance: 'scip' },
        { source: 'nC', target: 'nD', kind: 'calls', line: 21, column: 1, provenance: 'scip' },
        { source: 'nC', target: 'nA', kind: 'calls', line: 22, column: 1, provenance: 'heuristic' },
        { source: 'Impl1', target: 'IRunner', kind: 'implements', line: 50, column: 1, provenance: 'scip' },
        { source: 'Impl1', target: 'mRun', kind: 'contains', line: 55, column: 1 },
        { source: 'mRun', target: 'nB', kind: 'overrides', line: 56, column: 1, provenance: 'scip' },
        { source: 'route1', target: 'nA', kind: 'calls', line: 71, column: 1 },
        { source: 'route2', target: 'nB', kind: 'references', line: 76, column: 1 },
        { source: 'route3', target: 'nC', kind: 'calls', line: 81, column: 1 },
        ...extraIntraEdges,
      ];

      const edgesB: Edge[] = [
        { source: 'nE', target: 'nB', kind: 'calls', line: 12, column: 1, provenance: 'heuristic' },
        { source: 'Impl2', target: 'IRunner', kind: 'implements', line: 20, column: 1, provenance: 'scip' },
        { source: 'Sub1', target: 'BaseCls', kind: 'extends', line: 30, column: 1, provenance: 'tree-sitter' },
      ];

      const refsA: UnresolvedReference[] = [
        {
          fromNodeId: 'nA',
          referenceName: 'pkg.missingFn',
          referenceKind: 'calls',
          line: 3,
          column: 1,
          filePath: 'src/core.ts',
          language: 'typescript',
        },
        {
          fromNodeId: 'nB',
          referenceName: 'pkg.missingFn',
          referenceKind: 'calls',
          line: 13,
          column: 1,
          filePath: 'src/core.ts',
          language: 'typescript',
        },
        {
          fromNodeId: 'nC',
          referenceName: 'pkg.otherGap',
          referenceKind: 'calls',
          line: 23,
          column: 1,
          filePath: 'src/core.ts',
          language: 'typescript',
        },
        {
          fromNodeId: 'nC',
          referenceName: 'crate::mod::rustGap',
          referenceKind: 'calls',
          line: 24,
          column: 1,
          filePath: 'src/core.ts',
          language: 'typescript',
        },
      ];

      await store.storeFileBundles([
        {
          file: {
            path: 'src/core.ts',
            contentHash: 'hc',
            language: 'typescript',
            size: 900,
            modifiedAt: 500,
            indexedAt: 1000,
            nodeCount: nodesA.length,
          },
          nodes: nodesA,
          edges: edgesA,
          refs: refsA,
        },
        {
          file: {
            path: 'src/leaf.ts',
            contentHash: 'hl',
            language: 'typescript',
            size: 400,
            modifiedAt: 600,
            indexedAt: 1200,
            nodeCount: nodesB.length,
          },
          nodes: nodesB,
          edges: edgesB,
          refs: [],
        },
      ]);

      // 1. 2-hop mixed-direction neighborhood: nA reaches {nA, nB, nC, nE, route1, route2, route3, mRun}
      //    within <= 2 undirected hops, and MUST NOT reach 3-hop-only `nD`? Wait: nC <- route3 (2 hops),
      //    nA <- nC -> nD is 2 hops (in from nC, out to nD)! Let's add an isolated 3-hop chain `nD -> nF -> nG`:
      //    Right now from `nE`: 1-hop = `{nB}`; 2-hop = `{nA, nC, mRun, route2}` (so `nD`, `route1`, `route3` are 3 hops from `nE`!).
      const hoodMultiE = await store.gqlNeighborhoodIdsMulti(['nE']);
      expect(hoodMultiE.sort()).toEqual(['mRun', 'nA', 'nB', 'nC', 'nE', 'route2'].sort());
      expect(hoodMultiE).not.toContain('nD');

      const hoodSingleE = await store.gqlNeighborhoodIds('nE');
      expect(hoodSingleE.sort()).toEqual(['mRun', 'nA', 'nB', 'nC', 'route2'].sort());
      expect(hoodSingleE).not.toContain('nE');
      expect(await store.gqlNeighborhoodIdsMulti([])).toEqual([]);

      // 2. gqlImplementerCounts & gqlSupertypeImplCounts
      const implCounts = await store.gqlImplementerCounts(['IRunner', 'BaseCls', 'nA']);
      expect(implCounts.get('IRunner')).toBe(2);
      expect(implCounts.get('BaseCls')).toBe(1);
      expect(implCounts.has('nA')).toBe(false);

      const superCounts = await store.gqlSupertypeImplCounts(['Impl1', 'Sub1']);
      expect(superCounts).toEqual(
        expect.arrayContaining([
          { node: 'Impl1', supertype: 'IRunner', implementers: 2 },
          { node: 'Sub1', supertype: 'BaseCls', implementers: 1 },
        ])
      );

      // 3. gqlSynthEdges, gqlHeuristicTouchIds, gqlDirectedClosureIds (cyclic safe), gqlFlowWitnesses*
      const synth = await store.gqlSynthEdges(['nA', 'nB']);
      expect(synth.map((e) => `${e.sourceName}->${e.targetName}`)).toEqual(
        expect.arrayContaining(['sinkGamma->entryAlpha', 'peerEpsilon->bridgeBeta'])
      );
      // gqlHeuristicTouchIds matches SpannerStore's `CASE WHEN e.id IN (@ids) THEN e.id ELSE e.target END`
      const touchedFromBoth = await store.gqlHeuristicTouchIds(['nA', 'nC', 'nD']);
      expect([...touchedFromBoth].sort()).toEqual(['nC']);
      const touchedTargetOnly = await store.gqlHeuristicTouchIds(['nA', 'nD']);
      expect([...touchedTargetOnly].sort()).toEqual(['nA']);

      const closureOut = await store.gqlDirectedClosureIds('nA', 'outgoing', ['calls'], 5);
      expect(closureOut.sort()).toEqual(['nA', 'nB', 'nC', 'nD']);
      const closureIn2 = await store.gqlDirectedClosureIds('nB', 'incoming', ['calls'], 2);
      expect(closureIn2.sort()).toEqual(['nA', 'nC', 'nE', 'route1']);
      const closureIn3 = await store.gqlDirectedClosureIds('nB', 'incoming', ['calls'], 3);
      expect(closureIn3.sort()).toEqual(['nA', 'nB', 'nC', 'nE', 'route1', 'route3']);

      const witnesses = await store.gqlFlowWitnesses('nA', ['nC', 'nD']);
      expect(witnesses).toEqual([
        { sink: 'nD', hops: 3, pathIds: ['nA', 'nB', 'nC', 'nD'] },
        { sink: 'nC', hops: 2, pathIds: ['nA', 'nB', 'nC'] },
      ]);

      // Dense 6-layer complete bipartite diamond/hub graph (4^5 = 1,024 simple paths to sink!)
      // verifying polynomial O(V + E) BFS completion + exact shortest witness reconstruction
      const diamondNodes: Node[] = [
        mkNode('d_seed', 'function', 'diamondSeed', 'src/diamond.ts', 1),
        mkNode('d_sink', 'function', 'diamondSink', 'src/diamond.ts', 200),
      ];
      const diamondEdges: Edge[] = [];
      const LAYERS = 5;
      const WIDTH = 4;
      for (let l = 0; l < LAYERS; l++) {
        for (let w = 0; w < WIDTH; w++) {
          diamondNodes.push(
            mkNode(`d_${l}_${w}`, 'function', `layer${l}Node${w}`, 'src/diamond.ts', 10 + l * 10 + w)
          );
        }
      }
      for (let w = 0; w < WIDTH; w++) {
        diamondEdges.push({ source: 'd_seed', target: `d_0_${w}`, kind: 'calls', line: 2, column: w });
        diamondEdges.push({
          source: `d_${LAYERS - 1}_${w}`,
          target: 'd_sink',
          kind: 'calls',
          line: 190,
          column: w,
        });
      }
      for (let l = 0; l < LAYERS - 1; l++) {
        for (let u = 0; u < WIDTH; u++) {
          for (let v = 0; v < WIDTH; v++) {
            diamondEdges.push({
              source: `d_${l}_${u}`,
              target: `d_${l + 1}_${v}`,
              kind: 'calls',
              line: 20 + l * 10 + u,
              column: v,
            });
          }
        }
      }
      await store.storeFileBundles([
        {
          file: {
            path: 'src/diamond.ts',
            contentHash: 'hdiamond',
            language: 'typescript',
            size: 500,
            modifiedAt: 700,
            indexedAt: 1100,
            nodeCount: diamondNodes.length,
          },
          nodes: diamondNodes,
          edges: diamondEdges,
          refs: [],
        },
      ]);
      const diamondClosure = await store.gqlDirectedClosureIds('d_seed', 'outgoing', ['calls'], 7);
      expect(diamondClosure).toHaveLength(LAYERS * WIDTH + 1); // 20 intermediate + d_sink
      expect(diamondClosure).toContain('d_sink');
      const diamondWitness = await store.gqlFlowWitnesses('d_seed', ['d_sink']);
      expect(diamondWitness).toEqual([
        {
          sink: 'd_sink',
          hops: 6,
          pathIds: ['d_seed', 'd_0_0', 'd_1_0', 'd_2_0', 'd_3_0', 'd_4_0', 'd_sink'],
        },
      ]);
      await store.deleteFiles(['src/diamond.ts']);

      // 4. Streaming & buffered hydration readers
      const streamedByName: Node[] = [];
      const stStats = await store.streamNodesByNames(['entryAlpha', 'farDelta'], (b) =>
        streamedByName.push(...b)
      );
      expect(stStats.rows).toBe(2);
      expect(streamedByName.map((n) => n.id).sort()).toEqual(['nA', 'nD']);

      const streamedByPath: Node[] = [];
      await store.streamNodesByFilePaths(['src/leaf.ts'], (b) => streamedByPath.push(...b));
      expect(streamedByPath).toHaveLength(4);

      const streamedById: Node[] = [];
      await store.streamNodesByIds(['nB', 'nE'], (b) => streamedById.push(...b));
      expect(streamedById.map((n) => n.id).sort()).toEqual(['nB', 'nE']);

      const streamedOverrides: Edge[] = [];
      await store.streamVerifiedOverridesBySourceIds(['mRun'], (b) =>
        streamedOverrides.push(...b)
      );
      expect(streamedOverrides).toHaveLength(1);
      expect(await store.getVerifiedOverridesBySourceIds(['mRun'])).toHaveLength(1);

      const classMethods = await store.getMethodsOfClasses(['Impl1']);
      expect(classMethods.methods.map((m) => m.id)).toEqual(['mRun']);
      expect(classMethods.edges).toEqual([{ source: 'Impl1', target: 'mRun', kind: 'contains' }]);

      expect(
        (await store.getImplementsEdgesByTargetNames(['RunnerContract'])).map((e) => e.source).sort()
      ).toEqual(['Impl1', 'Impl2']);
      expect((await store.getIncomingEdgesForFiles(['src/core.ts'])).length).toBeGreaterThan(0);
      expect((await store.getNodesByFilePaths(['src/leaf.ts'])).length).toBe(4);
      expect((await store.getEdgesBySourceFiles(['src/leaf.ts'])).length).toBe(3);

      // 5. File projections, vocabulary, analytics & stats
      expect(await store.getAllFilePaths()).toEqual(['src/core.ts', 'src/leaf.ts']);
      expect((await store.getFilesByPaths(['src/core.ts'])).has('src/core.ts')).toBe(true);
      expect(await store.getDependentFilePaths('src/core.ts')).toEqual(['src/leaf.ts']);
      expect(await store.getDependencyFilePaths('src/core.ts')).toEqual(['src/leaf.ts']);
      expect((await store.getNodeNamesByFiles(['src/leaf.ts'])).sort()).toEqual([
        'BatchRunnerWorker',
        'ChildEngine',
        'farDelta',
        'peerEpsilon',
      ]);
      expect(
        [...((await store.getFilesContainingLowerNames(['fardelta'])).get('src/leaf.ts') ?? [])]
      ).toEqual(['fardelta']);
      expect(
        (await store.getNodeNamesGroupedByFile(['src/leaf.ts'])).get('src/leaf.ts')?.has('farDelta')
      ).toBe(true);

      const stats = await store.getStats();
      expect(stats.nodeCount).toBe(nodesA.length + nodesB.length);
      expect(stats.fileCount).toBe(2);
      expect(typeof stats.nodeCount).toBe('number');
      expect(await store.getLastIndexedAt()).toBe(1200);

      const dom = await store.getDominantFile();
      expect(dom?.filePath).toBe('src/core.ts');
      expect(dom?.edgeCount).toBeGreaterThanOrEqual(20);

      const topRoute = await store.getTopRouteFile();
      expect(topRoute).toEqual({ filePath: 'src/core.ts', routeCount: 3, totalRoutes: 3 });

      const manifest = await store.getRoutingManifest();
      expect(manifest?.totalRoutes).toBe(3);
      expect(manifest?.topHandlerFile).toBe('src/core.ts');

      expect(await store.getTopCallTargets(2)).toEqual([
        { id: 'nA', count: 2 },
        { id: 'nB', count: 2 },
      ]);
      expect((await store.getEdgeProvenanceCounts(['calls'])).length).toBeGreaterThan(0);

      // Segment vocabulary
      const segCounts = await store.getSegmentNameCounts(['runner', 'engine']);
      expect(segCounts.get('runner')).toBe(3);
      expect(segCounts.get('engine')).toBe(3);
      const coOccur = await store.getSegmentCoOccurrence(
        [
          { segment: 'runner', word: 'runner' },
          { segment: 'engine', word: 'engine' },
        ],
        2,
        10
      );
      expect(coOccur.map((c) => c.name)).toContain('FastRunnerEngine');
      expect(await store.getNamesForSegment('runner', 10)).toContain('FastRunnerEngine');
      expect((await store.getDistinctNodeNames(50, 0)).length).toBe(nodesA.length + nodesB.length);

      // Unresolved refs analytics, keyset pagination, mark-failed (`.` tail split matching SpannerStore) & delete
      expect(await store.getTopUnresolvedRefNames(5)).toEqual([
        { name: 'pkg.missingFn', count: 2 },
        { name: 'crate::mod::rustGap', count: 1 },
        { name: 'pkg.otherGap', count: 1 },
      ]);
      expect(await store.getUnresolvedDistinctCount()).toBe(3);

      const page1 = await store.getUnresolvedRefs(-1, 1);
      expect(page1).toHaveLength(1);
      const page2 = await store.getUnresolvedRefs(page1[0]!.seq, 10, page1[0]!.refId);
      expect(page2).toHaveLength(3);

      await store.markRefsFailedByIds([
        { refId: page2[1]!.refId, referenceName: page2[1]!.referenceName },
        { refId: page2[2]!.refId, referenceName: page2[2]!.referenceName },
      ]);
      const failedByDotTail = await store.getFailedRefsByTails(['otherGap']);
      expect(failedByDotTail).toHaveLength(1);
      expect(failedByDotTail[0]!.name_tail).toBe('otherGap');
      const failedByFullColon = await store.getFailedRefsByTails(['crate::mod::rustGap']);
      expect(failedByFullColon).toHaveLength(1);
      expect(failedByFullColon[0]!.name_tail).toBe('crate::mod::rustGap');

      await store.deleteRefsByIds([
        page1[0]!.refId,
        page2[0]!.refId,
        page2[1]!.refId,
        page2[2]!.refId,
      ]);
      expect(await store.getUnresolvedReferencesCount()).toBe(0);
    } finally {
      await store.close();
    }
  });

  it('serves search identically via default SearchShim AND via SPANNERCG_NO_SEARCH_SHIM=1 (including %, _, and trailing \\ query literals)', async () => {
    const cfg = pgCfg('search-modes');
    const store = await SpannerStore.create(cfg);
    const savedNoShim = process.env.SPANNERCG_NO_SEARCH_SHIM;

    try {
      const mkSym = (id: string, kind: Node['kind'], name: string, filePath: string): Node => ({
        id,
        kind,
        name,
        qualifiedName: `${filePath}::${name}`,
        filePath,
        language: 'typescript',
        startLine: 1,
        endLine: 5,
        startColumn: 0,
        endColumn: 1,
        signature: `${kind} ${name}()`,
        docstring: `Handles ${name} workflow`,
        updatedAt: 1,
      });

      await store.storeFileBundles([
        {
          file: {
            path: 'src/worker.ts',
            contentHash: 'hw',
            language: 'typescript',
            size: 300,
            modifiedAt: 1,
            indexedAt: 1,
            nodeCount: 8,
          },
          nodes: [
            mkSym('s1', 'class', 'WorkerService', 'src/worker.ts'),
            mkSym('s2', 'function', '__snake_case_helper__', 'src/worker.ts'),
            mkSym('s3', 'function', 'calc_100%_tax', 'src/worker.ts'),
            mkSym('s4', 'function', 'win_path\\\\trail', 'src/worker.ts'),
            mkSym('s5', 'function', 'plainHelper', 'src/worker.ts'),
            mkSym('s6', 'class', '決済ゲートウェイ', 'src/worker.ts'),
            mkSym('s7', 'function', 'caféHandler', 'src/worker.ts'),
            mkSym('s8', 'function', 'λEngine', 'src/worker.ts'),
          ],
          edges: [],
          refs: [],
        },
      ]);

      store.setProjectNameTokens(new Set(['acme']));
      expect([...store.getProjectNameTokens()]).toEqual(['acme']);

      // --- Mode A: Default SearchShim (node:sqlite FTS5) ---
      delete process.env.SPANNERCG_NO_SEARCH_SHIM;
      expect(await store.hasSearchShim()).toBe(true);

      const shimTop = await store.searchNodes('WorkerService', { limit: 10 });
      expect(shimTop[0]?.node.id).toBe('s1');
      const shimMulti = await store.searchNodesMulti(['WorkerService', 'plainHelper']);
      expect(shimMulti.get('WorkerService')?.[0]?.node.id).toBe('s1');
      expect(shimMulti.get('plainHelper')?.[0]?.node.id).toBe('s5');
      expect((await store.getNodesByName('WorkerService')).map((n) => n.id)).toEqual(['s1']);
      expect((await store.getNodesByNames(['WorkerService'])).get('WorkerService')?.[0]?.id).toBe(
        's1'
      );
      expect((await store.getNodesByLowerName('workerservice')).map((n) => n.id)).toEqual(['s1']);
      expect(
        (await store.getNodesByLowerNames(['workerservice'])).get('workerservice')?.[0]?.id
      ).toBe('s1');
      expect((await store.getNodesByNamePrefix('Worker')).map((n) => n.id)).toEqual(['s1']);
      expect((await store.findNodesByExactName(['WorkerService'])).map((r) => r.node.id)).toEqual([
        's1',
      ]);
      expect(
        (await store.findNodesByNameSubstring('Service')).map((r) => r.node.id)
      ).toEqual(['s1']);
      expect(
        (await store.findNodesByNameSubstringMulti(['Service'])).get('Service')?.[0]?.node.id
      ).toBe('s1');

      // --- Mode B: Server-side PostgreSQL search_tsv + escaped LIKE (`SPANNERCG_NO_SEARCH_SHIM=1`) ---
      process.env.SPANNERCG_NO_SEARCH_SHIM = '1';
      expect(await store.hasSearchShim()).toBe(false);

      // 1. Token, prefix, empty/unfiltered (`searchAllByFilters` limit * 5 parity), filter-only, path filter, and fuzzy typo search
      expect((await store.searchNodes('WorkerService'))[0]?.node.id).toBe('s1');
      expect((await store.searchNodes('Work'))[0]?.node.id).toBe('s1');
      expect((await store.searchNodes('kind:class')).map((r) => r.node.id).sort()).toEqual([
        's1',
        's6',
      ]);
      expect((await store.searchNodes('WorkerService path:worker'))[0]?.node.id).toBe('s1');
      expect((await store.searchNodes('plainHelpr')).map((r) => r.node.id)).toContain('s5');
      // Empty / whitespace unfiltered query delegates to searchAllByFilters({ limit: limit * 5 }) matching SpannerStore
      expect((await store.searchNodes('', { limit: 1 })).length).toBe(5);
      expect((await store.searchNodes('   ', { limit: 2 })).length).toBe(2);

      // 2. tsquery operator-heavy strings, punctuation-only strings, and non-ASCII / CJK queries (zero syntax errors!)
      await expect(store.searchNodes("! & | ( ) : ' \" * < >")).resolves.toEqual([]);
      await expect(store.searchNodes('AND OR NOT NEAR')).resolves.toEqual([]);
      await expect(store.searchNodes(':::: ... !@#$')).resolves.toEqual([]);
      const opWithToken = await store.searchNodes("Worker & ! ( ) | : ' \" * < >");
      expect(opWithToken[0]?.node.id).toBe('s1');

      expect((await store.searchNodes('決済ゲートウェイ'))[0]?.node.id).toBe('s6');
      expect((await store.searchNodes('決済'))[0]?.node.id).toBe('s6');
      expect((await store.searchNodes('caféHandler'))[0]?.node.id).toBe('s7');
      expect((await store.searchNodes('λEngine'))[0]?.node.id).toBe('s8');

      const pgMulti = await store.searchNodesMulti(['WorkerService', '決済ゲートウェイ']);
      expect(pgMulti.get('WorkerService')?.[0]?.node.id).toBe('s1');
      expect(pgMulti.get('決済ゲートウェイ')?.[0]?.node.id).toBe('s6');

      // 3. Direct name/prefix/exact lookups without SearchShim
      expect((await store.getNodesByName('WorkerService')).map((n) => n.id)).toEqual(['s1']);
      expect((await store.getNodesByNames(['WorkerService'])).get('WorkerService')?.[0]?.id).toBe(
        's1'
      );
      expect((await store.getNodesByLowerName('workerservice')).map((n) => n.id)).toEqual(['s1']);
      expect(
        (await store.getNodesByLowerNames(['workerservice'])).get('workerservice')?.[0]?.id
      ).toBe('s1');
      expect((await store.getNodesByNamePrefix('calc_100%')).map((n) => n.id)).toEqual(['s3']);
      expect((await store.findNodesByExactName(['WorkerService', 'plainHelper'])).length).toBe(2);

      // 4. Metacharacter & trailing-backslash safety (`%`, `_`, `\`)
      // `%` MUST NOT wildcard-match `WorkerService` or `plainHelper`!
      const pctSearch = await store.searchNodes('100%');
      expect(pctSearch.map((r) => r.node.id)).toEqual(['s3']);
      const doublePctLike = await store.searchNodes('%_tax');
      expect(doublePctLike.map((r) => r.node.id)).toEqual(['s3']);
      const barePctSub = await store.findNodesByNameSubstring('%');
      expect(barePctSub.map((r) => r.node.id)).toEqual(['s3']);

      // `_` MUST NOT wildcard-match single characters in `WorkerService` or `plainHelper`!
      const bareUnderscoreSub = await store.findNodesByNameSubstring('_');
      expect(bareUnderscoreSub.map((r) => r.node.id).sort()).toEqual(['s2', 's3', 's4']);
      const doubleUnderscoreSearch = await store.searchNodes('__');
      expect(doubleUnderscoreSearch.map((r) => r.node.id)).toEqual(['s2']);

      // Trailing `\` MUST NOT raise PostgreSQL `SQLSTATE 22025` (invalid escape sequence)!
      const trailingBackslashSearch = await store.searchNodes('win_path\\');
      expect(trailingBackslashSearch.map((r) => r.node.id)).toEqual(['s4']);
      const doubleBackslashSearch = await store.searchNodes('\\\\');
      expect(doubleBackslashSearch.map((r) => r.node.id)).toEqual(['s4']);
      const bareBackslashSub = await store.findNodesByNameSubstring('\\');
      expect(bareBackslashSub.map((r) => r.node.id)).toEqual(['s4']);
      const trailingBackslashSub = await store.findNodesByNameSubstring('path\\\\');
      expect(trailingBackslashSub.map((r) => r.node.id)).toEqual(['s4']);

      const multiSpecial = await store.findNodesByNameSubstringMulti(
        ['100%', 'path\\\\', 'Service'],
        { excludePrefix: true }
      );
      expect(multiSpecial.get('100%')?.map((r) => r.node.id)).toEqual(['s3']);
      expect(multiSpecial.get('path\\\\')?.map((r) => r.node.id)).toEqual(['s4']);
      expect(multiSpecial.get('Service')?.map((r) => r.node.id)).toEqual(['s1']);
    } finally {
      if (savedNoShim === undefined) delete process.env.SPANNERCG_NO_SEARCH_SHIM;
      else process.env.SPANNERCG_NO_SEARCH_SHIM = savedNoShim;
      await store.close();
    }
  });

  it('enforces strict single-winner casMetadata & stampMetadataAtomic writer_epoch fencing under concurrent transactions', async () => {
    const cfg = pgCfg('cas-fence');
    const store = await SpannerStore.create(cfg);

    try {
      // 1. Missing-row initial CAS race: 10 concurrent writers contend for `cur === null`
      const initWins = await Promise.all(
        Array.from({ length: 10 }, (_, idx) =>
          store.casMetadata('init_once_key', `winner_${idx}`, (cur) => cur === null)
        )
      );
      expect(initWins.filter(Boolean)).toHaveLength(1);
      const winnerIdx = initWins.findIndex(Boolean);
      expect(await store.getMetadata('init_once_key')).toBe(`winner_${winnerIdx}`);

      // 2. Monotonic writer_epoch contention across shuffled concurrent epochs
      const fenceKey = 'writer_epoch:acme/payments';
      const epochs = [1, 5, 3, 8, 4, 2, 7, 6];
      await Promise.all(
        epochs.map((ep) =>
          store.casMetadata(fenceKey, String(ep), (cur) => cur === null || Number(cur) < ep)
        )
      );
      expect(await store.getMetadata(fenceKey)).toBe('8');

      // 3. Stale zombie writer (epoch 5) rejected atomically by stampMetadataAtomic
      const zombieStamped = await store.stampMetadataAtomic(
        { indexed_commit_sha: 'deadbeef_zombie', schema_version: '1' },
        { key: fenceKey, expect: (cur) => cur === '5' }
      );
      expect(zombieStamped).toBe(false);
      expect(await store.getMetadata('indexed_commit_sha')).toBeNull();

      // 4. Active writer (epoch 8) succeeds atomically
      const liveStamped = await store.stampMetadataAtomic(
        { indexed_commit_sha: 'cafebabe_live', schema_version: '1' },
        { key: fenceKey, expect: (cur) => cur === '8' }
      );
      expect(liveStamped).toBe(true);
      expect(await store.getMetadata('indexed_commit_sha')).toBe('cafebabe_live');
    } finally {
      await store.close();
    }
  });

  it('keeps the shared pg.Pool alive across store.close() for sibling schemas and drops only the target schema via CASCADE on dropDatabase()', async () => {
    const cfgA = pgCfg('sib-a');
    const cfgB = pgCfg('sib-b');
    const storeA = await SpannerStore.create(cfgA);
    const storeB = await SpannerStore.create(cfgB);

    try {
      await storeA.setMetadata('owner', 'repo-a');
      await storeB.setMetadata('owner', 'repo-b');
      expect(getActivePostgresPoolCount()).toBe(1);

      // Closing storeA MUST NOT end the shared pool backing storeB!
      await storeA.close();
      expect(await storeB.getMetadata('owner')).toBe('repo-b');
      expect(getActivePostgresPoolCount()).toBe(1);

      // Reopen storeA and dropDatabase() -> drops ONLY cfgA's schema via CASCADE
      const reopenedA = SpannerStore.open(cfgA);
      await reopenedA.dropDatabase();
      await reopenedA.close();

      // Probing dropped schema throws NOT_FOUND (grpcCode === 5), while sibling B is untouched
      const probeA = SpannerStore.open(cfgA);
      try {
        await expect(probeA.getMetadata('owner')).rejects.toMatchObject({ grpcCode: 5 });
      } finally {
        await probeA.close();
      }
      expect(await storeB.getMetadata('owner')).toBe('repo-b');
    } finally {
      await storeB.close();
    }
  });

  it('round-trips spanner-push and spanner-hydrate end-to-end against SpannerStore (backend: "postgres") with 100% SqliteStore parity', async () => {
    const cfg = pgCfg('push-hydrate');
    const tmpProject = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-push-hydrate-'));
    const tmpScratchDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-scratch-'));
    let cg: CodeGraph | null = null;
    let remoteStore: SpannerStore | null = null;
    let scratchDb: ReturnType<typeof createDatabase>['db'] | null = null;

    try {
      fs.mkdirSync(path.join(tmpProject, 'src'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpProject, 'src', 'base.ts'),
        `export class BaseService {
  start(): void {
    this.configure();
  }
  configure(): void {}
}
export interface Runner {
  run(): void;
}
`
      );
      fs.writeFileSync(
        path.join(tmpProject, 'src', 'worker.ts'),
        `import { BaseService, Runner } from './base';

export class WorkerService extends BaseService implements Runner {
  run(): void {
    this.start();
    helper();
  }
}

export function helper(): number {
  return 42;
}
`
      );
      fs.writeFileSync(
        path.join(tmpProject, 'src', 'main.ts'),
        `import { WorkerService } from './worker';

export function main(): void {
  const w = new WorkerService();
  w.run();
}
`
      );

      cg = await CodeGraph.init(tmpProject, {
        config: { include: ['src/**/*.ts'], exclude: [] },
      } as never);
      await cg.indexAll();

      const queries = (cg as unknown as { queries: QueryBuilder }).queries;
      const raw = (
        cg as unknown as {
          db: { getDb(): { prepare(sql: string): { all(...a: unknown[]): unknown[] } } };
        }
      ).db.getDb();
      const sqliteStore = new SqliteStore(queries);

      // 1. openOrCreateSpannerStore hits NOT_FOUND (grpcCode=5) on fresh schema and auto-creates it!
      remoteStore = await openOrCreateSpannerStore(cfg);
      const firstPush = await pushGraphToSpanner({
        raw,
        queries,
        store: remoteStore,
        projectRoot: tmpProject,
        storeSource: true,
      });
      expect(firstPush.filesPushed).toBe(3);
      expect(firstPush.filesDeleted).toBe(0);
      expect(await remoteStore.getMetadata('schema_version')).toBe('1');
      expect(await remoteStore.getMetadata('store_source')).toBe('1');

      // Stored source bodies round-trip accurately
      const storedBodies = await remoteStore.getFileContents(['src/worker.ts', 'src/main.ts']);
      expect(storedBodies.get('src/worker.ts')).toContain('export class WorkerService');
      expect(storedBodies.get('src/main.ts')).toContain('new WorkerService()');

      // 2. Full parity between local SqliteStore and remote PostgresGraphStore
      expect(await remoteStore.getNodeAndEdgeCount()).toEqual(
        await sqliteStore.getNodeAndEdgeCount()
      );
      const [pgStats, sqStats] = await Promise.all([
        remoteStore.getStats(),
        sqliteStore.getStats(),
      ]);
      expect(pgStats.nodeCount).toBe(sqStats.nodeCount);
      expect(pgStats.edgeCount).toBe(sqStats.edgeCount);
      expect(pgStats.fileCount).toBe(sqStats.fileCount);
      expect(pgStats.nodesByKind).toEqual(sqStats.nodesByKind);
      expect(pgStats.edgesByKind).toEqual(sqStats.edgesByKind);

      const tSqlite = new GraphTraverser(sqliteStore);
      const tPostgres = new GraphTraverser(remoteStore);
      const workerRun = (await sqliteStore.getNodesByName('run')).find((n) => n.kind === 'method')!;
      const [bfsSq, bfsPg] = await Promise.all([
        tSqlite.traverseBFS(workerRun.id, { direction: 'both', maxDepth: 3 }),
        tPostgres.traverseBFS(workerRun.id, { direction: 'both', maxDepth: 3 }),
      ]);
      expect([...bfsPg.nodes.keys()].sort()).toEqual([...bfsSq.nodes.keys()].sort());

      const dump = await remoteStore.dumpGraphForVerification();
      expect(dump.nodes.length).toBe(sqStats.nodeCount);
      expect(dump.edges.length).toBe(sqStats.edgeCount);

      // 3. Stateless delta hydration (`hydrateScratchFromRemote` + `hydrateDirtyFilesForPush`)
      fs.writeFileSync(
        path.join(tmpProject, 'src', 'worker.ts'),
        `import { BaseService, Runner } from './base';

export class WorkerService extends BaseService implements Runner {
  run(): void {
    this.start();
    helper();
    extraStep();
  }
}

export function helper(): number {
  return 42;
}

export function extraStep(): string {
  return 'hydrated';
}
`
      );

      const createdScratch = createDatabase(path.join(tmpScratchDir, 'scratch.db'));
      scratchDb = createdScratch.db;
      scratchDb.exec(
        fs.readFileSync(path.join(__dirname, '..', 'src', 'db', 'schema.sql'), 'utf8')
      );
      const scratchQb = new QueryBuilder(scratchDb);

      const hydrated = await hydrateScratchFromRemote({
        queries: scratchQb,
        store: remoteStore,
        projectRoot: tmpProject,
      });
      expect(hydrated.inventory).toBe(3);
      expect(hydrated.changed).toEqual(['src/worker.ts']);
      expect(hydrated.removed).toEqual([]);
      expect(hydrated.pulledNodes).toBeGreaterThan(0);
      expect(hydrated.pulledEdges).toBeGreaterThan(0);

      // Also exercise hydrateDirtyFilesForPush completion read
      scratchQb.setMetadata('push_dirty_files', JSON.stringify(['src/main.ts']));
      const completedDirty = await hydrateDirtyFilesForPush({
        queries: scratchQb,
        store: remoteStore,
      });
      expect(completedDirty).toBe(1);
      expect(scratchQb.getNodesByFile('src/main.ts').length).toBeGreaterThan(0);

      // Re-index locally & incremental push to Postgres converges cleanly
      await cg.sync();
      const incPush = await pushGraphToSpanner({
        raw,
        queries,
        store: remoteStore,
        projectRoot: tmpProject,
        storeSource: true,
      });
      expect(incPush.filesPushed).toBeGreaterThanOrEqual(1);
      expect(await remoteStore.getNodeAndEdgeCount()).toEqual(
        await sqliteStore.getNodeAndEdgeCount()
      );
      expect((await remoteStore.getNodesByName('extraStep')).length).toBe(1);
    } finally {
      try {
        scratchDb?.close();
      } catch {
        /* ignore */
      }
      await remoteStore?.close().catch(() => undefined);
      cg?.destroy();
      fs.rmSync(tmpProject, { recursive: true, force: true });
      fs.rmSync(tmpScratchDir, { recursive: true, force: true });
    }
  }, 120_000);

  it('handles empty-input short-circuits, empty-graph aggregates, precomputed agg_* metadata caches, callback exceptions, and filter directives cleanly', async () => {
    const cfg = pgCfg('boundaries');
    const store = await SpannerStore.create(cfg);
    const savedNoShim = process.env.SPANNERCG_NO_SEARCH_SHIM;

    try {
      // 1. Empty-graph state & short-circuits across all batched APIs
      expect(await store.hasAnyGraphRows()).toBe(false);
      expect(await store.scipCoverageExists()).toBe(false);
      expect(await store.getLastIndexedAt()).toBeNull();
      expect(await store.getDominantFile()).toBeNull();
      expect(await store.getTopRouteFile()).toBeNull();
      expect(await store.getRoutingManifest()).toBeNull();
      expect(await store.getAllNodeIds()).toEqual([]);
      expect((await store.getNodesByIds([])).size).toBe(0);
      expect(await store.getEdgesForNodes([], 'both')).toEqual([]);
      expect(await store.getEdgesForNodes(['none'], 'outgoing', ['calls'])).toEqual([]);
      expect(await store.getEdgesForNodes(['none'], 'incoming')).toEqual([]);
      expect(await store.getEdgesAndNeighbors([], 'both')).toEqual({ edges: [], nodes: new Map() });
      expect((await store.getEdgesAndNeighbors(['none'], 'outgoing', ['calls'])).edges).toEqual([]);
      expect((await store.getEdgesAndNeighbors(['none'], 'incoming')).edges).toEqual([]);
      expect(await store.findEdgesBetweenNodes([])).toEqual([]);
      expect((await store.getFilesByPaths([])).size).toBe(0);
      expect((await store.getFileContents([])).size).toBe(0);
      await store.putFileContents([]);
      expect(await store.filterPathsWithRemoteNodes([])).toEqual([]);
      expect(await store.getIncomingEdgesForFiles([])).toEqual([]);
      expect(await store.getNodesByFilePaths([])).toEqual([]);
      expect(await store.getEdgesBySourceFiles([])).toEqual([]);
      expect(await store.getImplementsEdgesByTargetNames([])).toEqual([]);
      expect(await store.getMethodsOfClasses([])).toEqual({ edges: [], methods: [] });
      expect(await store.getFailedRefsByTails([])).toEqual([]);
      expect(await store.getVerifiedOverridesBySourceIds([])).toEqual([]);
      expect(await store.getNodeNamesByFiles([])).toEqual([]);
      expect((await store.getFilesContainingLowerNames([])).size).toBe(0);
      expect((await store.getNodeNamesGroupedByFile([])).size).toBe(0);
      expect((await store.getSegmentNameCounts([])).size).toBe(0);
      expect(await store.getSegmentCoOccurrence([], 1, 5)).toEqual([]);
      await store.storeFileBundles([]);
      await store.deleteFiles([]);
      expect(await store.insertEdges([])).toBe(0);
      await store.deleteRefsByIds([]);
      await store.markRefsFailedByIds([]);
      expect((await store.gqlImplementerCounts([])).size).toBe(0);
      expect(await store.gqlSupertypeImplCounts([])).toEqual([]);
      expect(await store.gqlSynthEdges([])).toEqual([]);
      expect((await store.gqlHeuristicTouchIds([])).size).toBe(0);
      expect(await store.gqlDirectedClosureIds('x', 'outgoing', [], 0)).toEqual([]);
      expect((await store.gqlFlowWitnessesMulti([], ['y'])).size).toBe(0);
      expect(await store.streamNodesByNames([], () => undefined)).toEqual({
        rows: 0,
        firstRowMs: 0,
        procMs: 0,
      });
      expect(await store.streamNodesByFilePaths([], () => undefined)).toEqual({
        rows: 0,
        firstRowMs: 0,
        procMs: 0,
      });
      expect(await store.streamNodesByIds([], () => undefined)).toEqual({
        rows: 0,
        firstRowMs: 0,
        procMs: 0,
      });
      expect(await store.streamVerifiedOverridesBySourceIds([], () => undefined)).toEqual({
        rows: 0,
        firstRowMs: 0,
        procMs: 0,
      });
      expect(await store.getEdgeProvenanceCounts()).toEqual([]);

      // 2. Unresolved-only hasAnyGraphRows branch (before any files/nodes)
      await store.storeFileBundles([
        {
          file: {
            path: 'src/empty.ts',
            contentHash: 'he',
            language: 'typescript',
            size: 10,
            modifiedAt: 1,
            indexedAt: 1,
            nodeCount: 0,
          },
          nodes: [],
          edges: [],
          refs: [
            {
              fromNodeId: 'orphan:1',
              referenceName: 'ghost',
              referenceKind: 'calls',
              line: 1,
              column: 1,
              filePath: 'src/empty.ts',
              language: 'typescript',
            },
          ],
        },
      ]);
      expect(await store.hasAnyGraphRows()).toBe(true);

      // 3. Precomputed agg_* metadata fast paths & malformed JSON fallback + unguarded stampMetadataAtomic
      await store.setMetadata('agg_graph_stats', '{not-valid-json');
      expect((await store.getStats()).nodeCount).toBe(0);

      const syntheticStats = {
        nodeCount: 42,
        edgeCount: 99,
        fileCount: 7,
        nodesByKind: { function: 42 },
        edgesByKind: { calls: 99 },
        filesByLanguage: { typescript: 7 },
        dbSizeBytes: 0,
        walSizeBytes: 0,
        lastUpdated: 12345,
      };
      expect(
        await store.stampMetadataAtomic({
          agg_graph_stats: JSON.stringify(syntheticStats),
          agg_dominant_file: JSON.stringify({
            filePath: 'src/dom.ts',
            edgeCount: 30,
            nextEdgeCount: 5,
          }),
          agg_file_order: JSON.stringify(['src/empty.ts']),
        })
      ).toBe(true);
      expect(await store.stampMetadataAtomic({})).toBe(true);
      expect((await store.getStats()).nodeCount).toBe(42);
      expect((await store.getDominantFile())?.filePath).toBe('src/dom.ts');

      // Callback exceptions in casMetadata & stampMetadataAtomic propagate unwrapped
      await expect(
        store.casMetadata('cb_key', 'v', () => {
          throw new TypeError('custom-cas-callback-error');
        })
      ).rejects.toThrow(TypeError);
      await expect(
        store.stampMetadataAtomic(
          { a: '1' },
          {
            key: 'cb_key',
            expect: () => {
              throw new RangeError('custom-guard-callback-error');
            },
          }
        )
      ).rejects.toThrow(RangeError);

      // 4. Server-side search empty & filter-directive branches (`SPANNERCG_NO_SEARCH_SHIM=1`)
      process.env.SPANNERCG_NO_SEARCH_SHIM = '1';
      expect((await store.getNodesByNames([])).size).toBe(0);
      expect((await store.getNodesByLowerNames([])).size).toBe(0);
      expect(await store.findNodesByExactName([])).toEqual([]);
      expect((await store.findNodesByNameSubstringMulti([])).size).toBe(0);
      expect((await store.searchNodesMulti(['   '])).get('   ')).toEqual([]);

      await store.storeFileBundles([
        {
          file: {
            path: 'src/filt.ts',
            contentHash: 'hf',
            language: 'typescript',
            size: 50,
            modifiedAt: 1,
            indexedAt: 2,
            nodeCount: 1,
          },
          nodes: [
            {
              id: 'fn:filt',
              kind: 'function',
              name: 'FilterTarget',
              qualifiedName: 'src/filt.FilterTarget',
              filePath: 'src/filt.ts',
              language: 'typescript',
              startLine: 1,
              endLine: 3,
              startColumn: 0,
              endColumn: 1,
              updatedAt: 2,
            },
          ],
          edges: [],
          refs: [],
        },
      ]);

      expect(
        (
          await store.searchNodes('Filter lang:typescript name:Target', {
            kinds: ['function'],
            languages: ['typescript'],
          })
        ).map((r) => r.node.id)
      ).toEqual(['fn:filt']);
      expect(
        (
          await store.findNodesByExactName(['FilterTarget'], {
            kinds: ['function'],
            languages: ['typescript'],
          })
        ).map((r) => r.node.id)
      ).toEqual(['fn:filt']);
      expect(
        (
          await store.findNodesByNameSubstring('Target', {
            excludePrefix: true,
            kinds: ['function'],
            languages: ['typescript'],
          })
        ).map((r) => r.node.id)
      ).toEqual(['fn:filt']);
    } finally {
      if (savedNoShim === undefined) delete process.env.SPANNERCG_NO_SEARCH_SHIM;
      else process.env.SPANNERCG_NO_SEARCH_SHIM = savedNoShim;
      await store.close();
    }
  });
});

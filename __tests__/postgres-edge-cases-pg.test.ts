/**
 * PostgreSQL Bulk Scale, Wire-Limit, Sanitization, Index-Ceiling & Crash-Recovery
 * Integration Suite (`__tests__/postgres-edge-cases-pg.test.ts`, `REQ-PAR-05`).
 *
 * Replaces Spanner-wire-specific `batchwrite-byte-cap-omni.test.ts` and
 * `batchwrite-recovery-omni.test.ts` with comprehensive live-PostgreSQL 18+
 * verification under the non-superuser `pgEnv.appUrl` role and `egress-guard.cjs`:
 *   1. >65,535-parameter wire ceiling bypass via columnar `UNNEST`: single
 *      `storeFileBundles` call pushing 4,200+ `nodes` (92,400+ column values)
 *      + 10,500+ `edges` (105,000+ column values) + 4,200+ `unresolved_refs`,
 *      plus single `RegistryStore.pushFileBundles` call pushing 10,500+
 *      `symbol_defs` + 10,500+ `symbol_refs` (>168,000 column values).
 *   2. UTF-8 byte-budget chunking (`SPANNERCG_PG_UNNEST_MAX_BYTES`): starved
 *      4 KiB & 1 KiB multi-chunk splits on fat `putFileContents` bodies,
 *      fat `nodes` docstrings/signatures, and `RegistryStore.pushFileBundles`
 *      produce 100% identical remote state to the default 32 MiB budget.
 *   3. Embedded `\u0000` NUL-byte sanitization across every graph & registry
 *      text/JSON column without `SQLSTATE 22021`.
 *   4. >2,704-byte B-tree index safety on high-entropy incompressible 3,900-byte
 *      ASCII and 3,900-byte multi-byte CJK/emoji `qualified_name` values (plus
 *      overlong surrogate-boundary clamping) across `left(qualified_name, 600)`
 *      and `gin_trgm_ops` indexes under both `SearchShim` and `SPANNERCG_NO_SEARCH_SHIM=1`.
 *   5. Intra-batch PK duplicates, partial/identical replay idempotency (`SQLSTATE 21000`
 *      proof across graph & registry even under multi-chunk concurrent waves),
 *      Stage-1 un-receipted crash/orphan healing (`T3`, `T4 + F6`), and stale-job
 *      `plannedHeal` cross-file incoming edge restoration.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CodeGraph } from '../src/index';
import { quotePgSchema } from '../src/backends/postgres/pg-ident';
import type { QueryBuilder } from '../src/db/queries';
import { pushGraphToSpanner } from '../src/db/spanner-push';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import { JobLedger, newJobId } from '../src/registry/job-ledger';
import {
  RegistryStore,
  type RegistryConfig,
  type RegistryFileBundle,
} from '../src/registry/registry-store';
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

const RUN = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;

function makeHash32(seed: number): Buffer {
  const buf = Buffer.alloc(32);
  buf.writeUInt32BE(seed >>> 0, 0);
  buf.writeUInt32BE((seed * 2654435761) >>> 0, 4);
  buf.writeUInt32BE((seed ^ 0x9e3779b9) >>> 0, 8);
  buf.writeUInt32BE((seed * 2246822519) >>> 0, 12);
  return buf;
}

/**
 * Deterministic xorshift32 generator producing high-entropy incompressible
 * printable ASCII strings of exact `targetBytes` length so PostgreSQL `pglz`
 * cannot compress them below the 2,704-byte B-tree tuple ceiling.
 */
function buildIncompressibleAscii(targetBytes: number, seed = 0x12345678, suffix = ''): string {
  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$:./-';
  const bodyLen = Math.max(0, targetBytes - Buffer.byteLength(suffix, 'utf8'));
  const chars = new Array<string>(bodyLen);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < bodyLen; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    chars[i] = alphabet[(x >>> 0) % alphabet.length]!;
  }
  return chars.join('') + suffix;
}

/**
 * Deterministic high-entropy multi-byte UTF-8 generator mixing 3-byte CJK
 * ideographs (`U+4E00..U+9EFF`) and 4-byte astral emoji (`U+1F600..U+1F64F`)
 * up to `targetBytes` UTF-8 bytes without splitting codepoints.
 */
function buildIncompressibleMultibyteUtf8(
  targetBytes: number,
  seed = 0x87654321,
  suffix = ''
): string {
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  const budget = Math.max(0, targetBytes - suffixBytes);
  const parts: string[] = [];
  let used = 0;
  let x = seed >>> 0 || 1;
  while (used < budget) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    const u = x >>> 0;
    const rem = budget - used;
    if (rem >= 4 && (u & 3) === 0) {
      // 4-byte UTF-8 astral codepoint (surrogate pair in UTF-16)
      const cp = 0x1f600 + (u % 80);
      parts.push(String.fromCodePoint(cp));
      used += 4;
    } else if (rem >= 3) {
      // 3-byte UTF-8 CJK Unified Ideograph
      const cp = 0x4e00 + (u % 20000);
      parts.push(String.fromCodePoint(cp));
      used += 3;
    } else {
      // Fill remaining 1-2 bytes with distinct ASCII
      parts.push(String.fromCharCode(65 + (u % 26)));
      used += 1;
    }
  }
  return parts.join('') + suffix;
}

function hasLoneSurrogate(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

describePg('PostgreSQL bulk scale, wire limits, sanitization, B-tree limits & retry recovery (REQ-PAR-05)', () => {
  let pgEnv!: PgTestEnvironment;
  const graphSchemas = new Set<string>();
  const registryDbs = new Set<string>();

  function graphCfg(suffix: string): SpannerStoreOptions {
    const database = `cg-edge-${suffix}-${RUN}`
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .slice(0, 62);
    graphSchemas.add(database);
    return {
      backend: 'postgres',
      gcpProjectId: 'postgres',
      instance: 'postgres',
      database,
      postgresUrl: pgEnv.appUrl,
    };
  }

  function regCfg(suffix: string): RegistryConfig {
    const database = `reg-edge-${suffix}-${RUN}`
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .slice(0, 50);
    registryDbs.add(database);
    return {
      backend: 'postgres',
      gcpProjectId: 'postgres',
      instance: 'postgres',
      database,
      postgresUrl: pgEnv.appUrl,
    } as unknown as RegistryConfig;
  }

  beforeAll(async () => {
    pgEnv = await requirePg();
    await initGrammars();
    await loadAllGrammars();
  }, 120_000);

  afterAll(async () => {
    if (!pgEnv) return;
    for (const db of graphSchemas) {
      const g = SpannerStore.open({
        backend: 'postgres',
        gcpProjectId: 'postgres',
        instance: 'postgres',
        database: db,
        postgresUrl: pgEnv.appUrl,
      });
      await g.dropDatabase().catch(() => undefined);
      await g.close().catch(() => undefined);
    }
    for (const rdb of registryDbs) {
      const r = RegistryStore.open({
        backend: 'postgres',
        gcpProjectId: 'postgres',
        instance: 'postgres',
        database: rdb,
        postgresUrl: pgEnv.appUrl,
      } as unknown as RegistryConfig);
      await r.dropDatabase().catch(() => undefined);
      await r.close().catch(() => undefined);
    }
    await pgEnv.stop();
  }, 120_000);

  it('bypasses PostgreSQL 65,535 uint16 bind-parameter ceiling via columnar UNNEST for 4,200+ nodes (92,400+ col values), 10,500+ edges, and 10,500+ registry defs/refs', async () => {
    const gStore = await SpannerStore.create(graphCfg('65k-graph'));
    const rStore = await RegistryStore.create(regCfg('65k-reg'));

    const NODE_COUNT = 4_200; // 4,200 * 22 = 92,400 column values (> 65,535!)
    const EDGE_COUNT = 10_500; // 10,500 * 10 = 105,000 column values (> 65,535!)
    const REF_COUNT = 4_200; // 4,200 * 12 = 50,400 column values
    const REG_SYM_COUNT = 10_500; // 10,500 defs + 10,500 refs (> 168,000 column values!)

    try {
      const nodes: Node[] = Array.from({ length: NODE_COUNT }, (_, i) => ({
        id: `fn:bulk:${i}`,
        kind: 'function',
        name: `bulkFn_${i}`,
        qualifiedName: `pkg.bulk.mod_${i >> 6}.bulkFn_${i}`,
        filePath: 'src/mega_bundle.ts',
        language: 'typescript',
        startLine: i * 3 + 1,
        endLine: i * 3 + 2,
        startColumn: 0,
        endColumn: 24,
        signature: `function bulkFn_${i}(x: number): number`,
        isExported: true,
        updatedAt: 1_700_000_000 + i,
      }));

      const edges: Edge[] = Array.from({ length: EDGE_COUNT }, (_, i) => ({
        source: `fn:bulk:${i % NODE_COUNT}`,
        target: `fn:bulk:${(i * 7 + 1) % NODE_COUNT}`,
        kind: 'calls',
        line: i + 1,
        column: (i % 40) + 1,
        provenance: 'tree-sitter',
      }));

      const refs: UnresolvedReference[] = Array.from({ length: REF_COUNT }, (_, i) => ({
        fromNodeId: `fn:bulk:${i}`,
        referenceName: `ext.pkg.remoteCall_${i}`,
        referenceKind: 'calls',
        line: i * 3 + 2,
        column: 4,
        filePath: 'src/mega_bundle.ts',
        language: 'typescript',
      }));

      const file: FileRecord = {
        path: 'src/mega_bundle.ts',
        contentHash: 'sha256-mega-bundle',
        language: 'typescript',
        size: NODE_COUNT * 64,
        modifiedAt: 1_700_000_000,
        indexedAt: 1_700_000_100,
        nodeCount: NODE_COUNT,
      };

      // Single `storeFileBundles` call pushing 92,400+ node column values & 105,000+ edge column values
      await gStore.storeFileBundles([{ nodes, edges, refs, file }]);

      const graphCounts = await gStore.getNodeAndEdgeCount();
      expect(typeof graphCounts.nodes).toBe('number');
      expect(typeof graphCounts.edges).toBe('number');
      expect(graphCounts).toEqual({ nodes: NODE_COUNT, edges: EDGE_COUNT });
      expect(await gStore.getUnresolvedReferencesCount()).toBe(REF_COUNT);

      const spotNodes = await gStore.getNodesByIds([
        'fn:bulk:0',
        `fn:bulk:${NODE_COUNT - 1}`,
      ]);
      expect(spotNodes.size).toBe(2);
      expect(spotNodes.get(`fn:bulk:${NODE_COUNT - 1}`)?.name).toBe(
        `bulkFn_${NODE_COUNT - 1}`
      );

      // Registry: single `pushFileBundles` call with 10,500 defs + 10,500 refs
      await rStore.ensureRepo('acme/mega-repo', { graphDatabase: 'cg-mega-repo' });
      const megaRegBundle: RegistryFileBundle = {
        path: 'src/mega_bundle.ts',
        fingerprint: 'fp-mega-v1',
        defs: Array.from({ length: REG_SYM_COUNT }, (_, i) => ({
          symbolHash: makeHash32(i + 1),
          symbolNorm: `acme.mega.bulkSym_${i}`,
          symbolFull: `scip-ts npm mega 1.0 src/mega_bundle.ts/bulkSym_${i}().`,
          nodeId: `fn:bulk:${i % NODE_COUNT}`,
          kind: 'function',
        })),
        refs: Array.from({ length: REG_SYM_COUNT }, (_, i) => ({
          symbolHash: makeHash32(100_000 + i),
          symbolNorm: `acme.ext.extSym_${i}`,
          symbolFull: `scip-ts npm ext 1.0 ext.ts/extSym_${i}().`,
          edgeKind: 'calls',
          nodeId: `fn:bulk:${i % NODE_COUNT}`,
          occCount: (i % 5) + 1,
          firstLine: i + 1,
        })),
      };

      await rStore.pushFileBundles(
        'acme/mega-repo',
        [megaRegBundle],
        [],
        { defKeys: new Map(), refKeys: new Map() }
      );

      const regCounts = await rStore.countRepoData('acme/mega-repo');
      expect(typeof regCounts.defs).toBe('number');
      expect(regCounts).toEqual({
        files: 1,
        defs: REG_SYM_COUNT,
        refs: REG_SYM_COUNT,
        jobs: 0,
      });

      const lastDefLookup = await rStore.lookupSymbol(makeHash32(REG_SYM_COUNT));
      expect(lastDefLookup.defs).toHaveLength(1);
      expect(lastDefLookup.defs[0]!.symbolNorm).toBe(
        `acme.mega.bulkSym_${REG_SYM_COUNT - 1}`
      );
      const lastRefLookup = await rStore.lookupSymbol(
        makeHash32(100_000 + REG_SYM_COUNT - 1)
      );
      expect(lastRefLookup.refs).toHaveLength(1);
      expect(lastRefLookup.refs[0]!.symbolNorm).toBe(
        `acme.ext.extSym_${REG_SYM_COUNT - 1}`
      );
    } finally {
      await gStore.close().catch(() => undefined);
      await rStore.close().catch(() => undefined);
    }
  }, 180_000);

  it('UTF-8 byte-budget chunking (SPANNERCG_PG_UNNEST_MAX_BYTES): starved 4KiB & 1KiB budgets split fat putFileContents, docstrings/signatures, and registry writes identically to default 32MiB budget', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-bytecap-'));
    const storeStarved = await SpannerStore.create(graphCfg('bytecap-starved'));
    const storeDefault = await SpannerStore.create(graphCfg('bytecap-default'));
    const regStarved = await RegistryStore.create(regCfg('bytecap-reg'));
    const savedBudget = process.env.SPANNERCG_PG_UNNEST_MAX_BYTES;

    try {
      const FILE_COUNT = 8;
      const expectedBodies = new Map<string, { content: string; hash: string }>();
      for (let i = 0; i < FILE_COUNT; i++) {
        // ~6 KB docstring + ~18 KB UTF-8 body (with multi-byte characters) so 4KiB
        // and 1KiB budgets force multi-chunk UNNEST splitting AND single-row >budget emission!
        const docPad = `doc_segment_${i}_λ_${'x'.repeat(80)} `.repeat(60);
        const bodyComment = `// body_payload_${i}_漢_${'y'.repeat(120)}\n`.repeat(130);
        const nextImport =
          i + 1 < FILE_COUNT ? `import { fn${i + 1} } from './mod${i + 1}';\n` : '';
        const callExpr = i + 1 < FILE_COUNT ? `fn${i + 1}(x) + ${i}` : `x + ${i}`;
        const source =
          `${nextImport}/** ${docPad} */\n` +
          `export function fn${i}(x: number): number {\n${bodyComment}  return ${callExpr};\n}\n`;
        const rel = `mod${i}.ts`;
        fs.writeFileSync(path.join(dir, rel), source);
        expectedBodies.set(rel, { content: source, hash: `h-mod-${i}` });
      }

      const cg = await CodeGraph.init(dir, { index: false });
      await cg.indexAll();
      const queries = (cg as unknown as { queries: QueryBuilder }).queries;
      const raw = (queries as unknown as { db: Parameters<typeof pushGraphToSpanner>[0]['raw'] })
        .db;

      // Push A: starved 1,024-byte UNNEST budget (every fat node & file_contents row
      // exceeds 1 KiB -> forces 1-row-per-chunk progress across all files!)
      process.env.SPANNERCG_PG_UNNEST_MAX_BYTES = '1024';
      await pushGraphToSpanner({
        raw,
        queries,
        store: storeStarved,
        projectRoot: dir,
        full: true,
        storeSource: true,
      });

      // Also verify `putFileContents` directly with a 48 KiB single row + multiple 12 KiB rows under 4 KiB budget
      process.env.SPANNERCG_PG_UNNEST_MAX_BYTES = '4096';
      const allPaths = [...expectedBodies.keys()];
      const starvedFiles = await storeStarved.getAllFiles();
      const hashByPath = new Map(starvedFiles.map((f) => [f.path, f.contentHash]));
      const fatOverrideBody = `export const MEGA = "${'Ω'.repeat(24_000)}";\n`; // >48 KiB UTF-8
      await storeStarved.putFileContents([
        ...allPaths.map((p) => ({
          path: p,
          content: p === 'mod0.ts' ? fatOverrideBody : expectedBodies.get(p)!.content,
          contentHash: hashByPath.get(p)!,
        })),
      ]);

      // Registry push under starved 2 KiB byte budget:
      process.env.SPANNERCG_PG_UNNEST_MAX_BYTES = '2048';
      await regStarved.ensureRepo('acme/bytecap', { graphDatabase: 'cg-bytecap' });
      const regBundles: RegistryFileBundle[] = Array.from({ length: 12 }, (_, i) => ({
        path: `mod${i}.ts`,
        fingerprint: `fp-${i}`,
        defs: Array.from({ length: 6 }, (__, j) => ({
          symbolHash: makeHash32(i * 100 + j + 1),
          symbolNorm: `acme.bytecap.mod${i}.sym_${j}_${'z'.repeat(300)}`,
          symbolFull: `scip-ts npm bytecap 1.0 mod${i}.ts/sym_${j}_${'w'.repeat(400)}().`,
          nodeId: `fn:${i}:${j}`,
          kind: 'function',
        })),
        refs: [],
      }));
      await regStarved.pushFileBundles(
        'acme/bytecap',
        regBundles,
        [],
        { defKeys: new Map(), refKeys: new Map() }
      );
      expect(await regStarved.countRepoData('acme/bytecap')).toEqual({
        files: 12,
        defs: 72,
        refs: 0,
        jobs: 0,
      });

      // Push B: default 32 MiB budget + identical fatOverrideBody on mod0.ts
      delete process.env.SPANNERCG_PG_UNNEST_MAX_BYTES;
      await pushGraphToSpanner({
        raw,
        queries,
        store: storeDefault,
        projectRoot: dir,
        full: true,
        storeSource: true,
      });
      await storeDefault.putFileContents([
        {
          path: 'mod0.ts',
          content: fatOverrideBody,
          contentHash: hashByPath.get('mod0.ts')!,
        },
      ]);
      cg.destroy();

      const dumpStarved = await storeStarved.dumpGraphForVerification();
      const dumpDefault = await storeDefault.dumpGraphForVerification();
      expect(dumpStarved.nodes.length).toBeGreaterThan(0);
      expect(dumpStarved).toEqual(dumpDefault);

      const bodiesStarved = await storeStarved.getFileContents(allPaths);
      const bodiesDefault = await storeDefault.getFileContents(allPaths);
      expect(bodiesStarved.size).toBe(FILE_COUNT);
      expect(bodiesStarved).toEqual(bodiesDefault);
      expect(bodiesStarved.get('mod0.ts')).toBe(fatOverrideBody);

      // Verify full multi-KB docstrings survived intact without truncation
      const fn0Starved = (await storeStarved.getNodesByName('fn0'))[0]!;
      const fn0Default = (await storeDefault.getNodesByName('fn0'))[0]!;
      expect(fn0Starved.docstring?.length).toBeGreaterThan(5_000);
      expect(fn0Starved.docstring).toBe(fn0Default.docstring);
    } finally {
      if (savedBudget === undefined) delete process.env.SPANNERCG_PG_UNNEST_MAX_BYTES;
      else process.env.SPANNERCG_PG_UNNEST_MAX_BYTES = savedBudget;
      await storeStarved.close().catch(() => undefined);
      await storeDefault.close().catch(() => undefined);
      await regStarved.close().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 180_000);

  it('sanitizes embedded \\u0000 NUL bytes across all graph & registry columns without SQLSTATE 22021 and protects >2,704-byte B-tree indexes on incompressible 3,900-byte ASCII & CJK/emoji qualified_name values', async () => {
    const gStore = await SpannerStore.create(graphCfg('nul-btree'));
    const rStore = await RegistryStore.create(regCfg('nul-btree-reg'));

    try {
      // 1. High-entropy incompressible 3,900-byte ASCII and 3,900-byte multi-byte CJK+emoji
      //    `qualified_name` values (plus an overlong 4,800-byte multi-byte string clamped cleanly
      //    to <= 4,000 UTF-8 bytes without lone UTF-16 surrogates).
      const asciiTailToken = '_TAIL_ASCII_3900_MARKER';
      const cjkTailToken = '_尾標記_3900_MARKER';
      const incompAscii3900 = buildIncompressibleAscii(3_900, 0xCAFE1234, asciiTailToken);
      const incompMultibyte3900 = buildIncompressibleMultibyteUtf8(
        3_900,
        0xBEEF5678,
        cjkTailToken
      );
      const overlongMultibyte4800 = buildIncompressibleMultibyteUtf8(4_800, 0xFACE9999);
      const overlongName3500 = buildIncompressibleAscii(3_500, 0x51515151);

      expect(Buffer.byteLength(incompAscii3900, 'utf8')).toBe(3_900);
      expect(Buffer.byteLength(incompMultibyte3900, 'utf8')).toBe(3_900);
      expect(Buffer.byteLength(overlongMultibyte4800, 'utf8')).toBe(4_800);

      // 2. Nodes, edges, files, file_contents, unresolved_refs, and project_metadata
      //    packed with embedded `\u0000` NUL bytes AND >2,704-byte incompressible strings.
      const nulNodeA: Node = {
        id: 'fn:nul\u0000:alpha',
        kind: 'function',
        name: 'nul\u0000Alpha\u0000Fn',
        qualifiedName: `pkg\u0000.${incompAscii3900}`, // 3,904 bytes clean (< 4,000)
        filePath: 'src/nul\u0000_file.ts',
        language: 'typescript',
        startLine: 1,
        endLine: 20,
        startColumn: 0,
        endColumn: 2,
        docstring: 'Doc\u0000 with\u0000 multiple\u0000 NULs',
        signature: 'function nulAlphaFn(\u0000x: string): void\u0000',
        visibility: 'public',
        isExported: true,
        decorators: ['@dec\u0000One', '@dec\u0000Two'],
        typeParameters: ['T\u0000Param'],
        returnType: 'Promise<\u0000void>',
        updatedAt: 1_700_000_500,
      };

      const btreeMultibyteNode: Node = {
        id: 'cls:btree:multibyte',
        kind: 'class',
        name: overlongName3500, // clamped cleanly to 2,000 bytes for `idx_nodes_name` & `idx_nodes_lower_name`
        qualifiedName: incompMultibyte3900, // full 3,900 UTF-8 bytes preserved!
        filePath: 'src/nul_file.ts',
        language: 'typescript',
        startLine: 25,
        endLine: 60,
        startColumn: 0,
        endColumn: 1,
        isExported: true,
        updatedAt: 1_700_000_501,
      };

      const clampedEmojiNode: Node = {
        id: 'cls:btree:clamped',
        kind: 'class',
        name: 'ClampedEmojiClass',
        qualifiedName: overlongMultibyte4800, // clamped to <= 4,000 bytes without splitting astral emoji!
        filePath: 'src/nul_file.ts',
        language: 'typescript',
        startLine: 65,
        endLine: 90,
        startColumn: 0,
        endColumn: 1,
        isExported: true,
        updatedAt: 1_700_000_502,
      };

      const nulEdge: Edge = {
        source: 'fn:nul\u0000:alpha',
        target: 'cls:btree:multibyte',
        kind: 'calls',
        line: 10,
        column: 4,
        provenance: 'tree-sitter',
        metadata: { detail: 'call\u0000meta', nested: ['item\u00001'] },
      };

      const nulRef: UnresolvedReference = {
        fromNodeId: 'fn:nul\u0000:alpha',
        referenceName: `ext\u0000.${buildIncompressibleAscii(3_200, 0x7777)}`,
        referenceKind: 'calls',
        line: 12,
        column: 6,
        candidates: ['cand\u0000A', 'cand\u0000B'],
        filePath: 'src/nul\u0000_file.ts',
        language: 'typescript',
      };

      const nulFile: FileRecord = {
        path: 'src/nul\u0000_file.ts',
        contentHash: 'hash\u0000_nul_v1',
        scipDocHash: 'scip\u0000_doc',
        extractorVersion: '0.1.19\u0000',
        language: 'typescript',
        size: 512,
        modifiedAt: 1_700_000_500,
        indexedAt: 1_700_000_505,
        nodeCount: 3,
        errors: ['parse\u0000warning'],
      };

      await gStore.storeFileBundles([
        {
          nodes: [nulNodeA, btreeMultibyteNode, clampedEmojiNode],
          edges: [nulEdge],
          refs: [nulRef],
          file: nulFile,
        },
      ]);

      await gStore.putFileContents([
        {
          path: 'src/nul\u0000_file.ts',
          content: 'export function nul\u0000Alpha\u0000Fn() {\u0000 return 1; }\n',
          contentHash: 'hash\u0000_nul_v1',
        },
      ]);

      await gStore.setMetadata('meta\u0000key', 'meta\u0000val');
      expect(await gStore.getMetadata('metakey')).toBe('metaval');

      // Verify NUL stripping across every stored graph field
      const gotAlpha = await gStore.getNodeById('fn:nul:alpha');
      expect(gotAlpha).not.toBeNull();
      expect(gotAlpha!.name).toBe('nulAlphaFn');
      expect(gotAlpha!.filePath).toBe('src/nul_file.ts');
      expect(gotAlpha!.docstring).toBe('Doc with multiple NULs');
      expect(gotAlpha!.signature).toBe('function nulAlphaFn(x: string): void');
      expect(gotAlpha!.decorators).toEqual(['@decOne', '@decTwo']);
      expect(gotAlpha!.typeParameters).toEqual(['TParam']);
      expect(gotAlpha!.returnType).toBe('Promise<void>');
      expect(gotAlpha!.qualifiedName).toBe(`pkg.${incompAscii3900}`);
      expect(gotAlpha!.qualifiedName.includes('\0')).toBe(false);

      const gotEdges = await gStore.getOutgoingEdges('fn:nul:alpha');
      expect(gotEdges).toHaveLength(1);
      expect(gotEdges[0]!.metadata).toEqual({ detail: 'callmeta', nested: ['item1'] });

      const gotContents = await gStore.getFileContents(['src/nul_file.ts']);
      expect(gotContents.get('src/nul_file.ts')).toBe(
        'export function nulAlphaFn() { return 1; }\n'
      );

      const gotRefs = await gStore.getUnresolvedRefs(-1, 10);
      expect(gotRefs).toHaveLength(1);
      expect(gotRefs[0]!.fromNodeId).toBe('fn:nul:alpha');
      expect(gotRefs[0]!.referenceName.includes('\0')).toBe(false);
      expect(Buffer.byteLength(gotRefs[0]!.referenceName, 'utf8')).toBe(2_000);
      expect(gotRefs[0]!.candidates).toEqual(['candA', 'candB']);

      // Mark ref failed with NUL + overlong tail to exercise partial index `idx_unresolved_failed_tail`
      await gStore.markRefsFailedByIds([
        {
          refId: gotRefs[0]!.refId,
          referenceName: `pkg.tail\u0000_${buildIncompressibleAscii(2_900, 0x3333)}`,
        },
      ]);

      // Verify 3,900-byte incompressible multi-byte `qualified_name` round-trips 100% intact
      // and overlong 4,800-byte emoji `qualified_name` clamps cleanly <= 4,000 bytes without
      // lone surrogates or U+FFFD replacement characters!
      const gotMulti = await gStore.getNodeById('cls:btree:multibyte');
      expect(gotMulti).not.toBeNull();
      expect(gotMulti!.qualifiedName).toBe(incompMultibyte3900);
      expect(Buffer.byteLength(gotMulti!.name, 'utf8')).toBe(2_000);

      const gotClamped = await gStore.getNodeById('cls:btree:clamped');
      expect(gotClamped).not.toBeNull();
      expect(Buffer.byteLength(gotClamped!.qualifiedName, 'utf8')).toBeLessThanOrEqual(4_000);
      expect(Buffer.byteLength(gotClamped!.qualifiedName, 'utf8')).toBeGreaterThanOrEqual(3_997);
      expect(gotClamped!.qualifiedName.includes('\uFFFD')).toBe(false);
      expect(hasLoneSurrogate(gotClamped!.qualifiedName)).toBe(false);

      // Query exact & substring matches on the 3,900-byte `qualified_name`s under BOTH
      // `SearchShim` and `SPANNERCG_NO_SEARCH_SHIM=1` (exercising `idx_nodes_qualified_name`
      // `left(qualified_name, 600)` + `idx_nodes_qname_trgm` `gin_trgm_ops`)!
      expect(
        (await gStore.getNodesByQualifiedNameExact(`pkg.${incompAscii3900}`)).map((n) => n.id)
      ).toEqual(['fn:nul:alpha']);
      expect(
        (await gStore.getNodesByQualifiedNameExact(incompMultibyte3900)).map((n) => n.id)
      ).toEqual(['cls:btree:multibyte']);

      const savedNoShim = process.env.SPANNERCG_NO_SEARCH_SHIM;
      process.env.SPANNERCG_NO_SEARCH_SHIM = '1';
      try {
        expect(
          (await gStore.getNodesByQualifiedNameExact(`pkg.${incompAscii3900}`)).map((n) => n.id)
        ).toEqual(['fn:nul:alpha']);
        expect(
          (await gStore.getNodesByQualifiedNameExact(incompMultibyte3900)).map((n) => n.id)
        ).toEqual(['cls:btree:multibyte']);

        const tailHitsAscii = await gStore.searchNodes(asciiTailToken.toLowerCase(), {
          limit: 10,
        });
        expect(tailHitsAscii.map((h) => h.node.id)).toContain('fn:nul:alpha');

        const tailHitsCjk = await gStore.searchNodes(cjkTailToken, { limit: 10 });
        expect(tailHitsCjk.map((h) => h.node.id)).toContain('cls:btree:multibyte');
      } finally {
        if (savedNoShim === undefined) delete process.env.SPANNERCG_NO_SEARCH_SHIM;
        else process.env.SPANNERCG_NO_SEARCH_SHIM = savedNoShim;
      }

      // 3. Registry NUL sanitization + >2,704-byte covering index safety (`defs_by_symbol` / `refs_by_symbol`)
      await rStore.ensureRepo('acme/nul-reg', {
        graphDatabase: 'cg-nul\u0000-reg',
        gitRemote: 'https://git.example.com/acme/nul\u0000.git',
        defaultBranch: 'main\u0000',
      });
      const repoRow = await rStore.getRepo('acme/nul-reg');
      expect(repoRow?.graph_database).toBe('cg-nul-reg');
      expect(repoRow?.git_remote).toBe('https://git.example.com/acme/nul.git');
      expect(repoRow?.default_branch).toBe('main');

      const incompSymNorm3400 = `sym\u0000_${buildIncompressibleMultibyteUtf8(3_400, 0x4242)}`;
      const nulHash = makeHash32(999_001);
      await rStore.pushFileBundles(
        'acme/nul-reg',
        [
          {
            path: 'src/nul_reg.ts',
            fingerprint: 'fp\u0000-v1',
            defs: [
              {
                symbolHash: nulHash,
                symbolNorm: incompSymNorm3400,
                symbolFull: `scip-ts\u0000 npm pkg 1.0 ${incompAscii3900}`,
                nodeId: 'fn:nul\u0000:1',
                kind: 'func\u0000tion',
              },
            ],
            refs: [
              {
                symbolHash: nulHash,
                symbolNorm: incompSymNorm3400,
                symbolFull: `scip-ts\u0000 npm pkg 1.0 ${incompAscii3900}`,
                edgeKind: 'calls',
                nodeId: 'fn:nul\u0000:caller',
                occCount: 3,
                firstLine: 15,
              },
            ],
          },
        ],
        [],
        { defKeys: new Map(), refKeys: new Map() }
      );

      expect((await rStore.getRegistryFiles('acme/nul-reg')).get('src/nul_reg.ts')).toBe('fp-v1');
      const symRes = await rStore.lookupSymbol(nulHash);
      expect(symRes.defs).toHaveLength(1);
      expect(symRes.defs[0]!.nodeId).toBe('fn:nul:1');
      expect(symRes.defs[0]!.kind).toBe('function');
      expect(symRes.defs[0]!.symbolNorm.includes('\0')).toBe(false);
      expect(Buffer.byteLength(symRes.defs[0]!.symbolNorm, 'utf8')).toBeLessThanOrEqual(2_000);
      expect(hasLoneSurrogate(symRes.defs[0]!.symbolNorm)).toBe(false);
      expect(symRes.refs).toHaveLength(1);
      expect(symRes.refs[0]!.nodeId).toBe('fn:nul:caller');
    } finally {
      await gStore.close().catch(() => undefined);
      await rStore.close().catch(() => undefined);
    }
  }, 120_000);

  it('survives intra-batch PK duplicates and identical + partially-overlapping batch replays across storeFileBundles, insertEdges, putFileContents, and RegistryStore.pushFileBundles without SQLSTATE 21000', async () => {
    const gStore = await SpannerStore.create(graphCfg('idempotency'));
    const rStore = await RegistryStore.create(regCfg('idempotency-reg'));
    const savedMaxMods = process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS;
    const savedGroups = process.env.SPANNERCG_REGISTRY_GROUPS;

    try {
      // 1. `T3` parity + intra-batch duplicate node/edge PKs:
      //    Single bundle with duplicate node IDs (last wins), duplicate edge PKs (first wins),
      //    and two identical unresolved refs + one distinct ref (`count === 3`, NOT doubled on replay!).
      const n1v1: Node = {
        id: 'fn:idem:1',
        kind: 'function',
        name: 'idemOne',
        qualifiedName: 'svc.idemOne',
        filePath: 'svc.go',
        language: 'go',
        startLine: 1,
        endLine: 5,
        startColumn: 0,
        endColumn: 1,
        docstring: 'v1',
        updatedAt: 100,
      };
      const n1v2: Node = { ...n1v1, docstring: 'v2-winner', endLine: 8, updatedAt: 200 };
      const n2: Node = {
        id: 'fn:idem:2',
        kind: 'function',
        name: 'idemTwo',
        qualifiedName: 'svc.idemTwo',
        filePath: 'svc.go',
        language: 'go',
        startLine: 10,
        endLine: 15,
        startColumn: 0,
        endColumn: 1,
        updatedAt: 200,
      };
      const n3: Node = {
        id: 'fn:idem:3',
        kind: 'function',
        name: 'idemThree',
        qualifiedName: 'other.idemThree',
        filePath: 'other.go',
        language: 'go',
        startLine: 1,
        endLine: 6,
        startColumn: 0,
        endColumn: 1,
        updatedAt: 200,
      };

      const e1First: Edge = {
        source: 'fn:idem:1',
        target: 'fn:idem:2',
        kind: 'calls',
        line: 3,
        column: 2,
        provenance: 'scip',
      };
      const e1Dup: Edge = { ...e1First, provenance: 'heuristic' };

      const dupRef: UnresolvedReference = {
        fromNodeId: 'fn:idem:1',
        referenceName: 'client.Dial',
        referenceKind: 'calls',
        line: 4,
        column: 3,
        filePath: 'svc.go',
        language: 'go',
      };
      const otherRef: UnresolvedReference = {
        fromNodeId: 'fn:idem:1',
        referenceName: 'client.Close',
        referenceKind: 'calls',
        line: 5,
        column: 3,
        filePath: 'svc.go',
        language: 'go',
      };

      const fileSvc: FileRecord = {
        path: 'svc.go',
        contentHash: 'h-svc-1',
        language: 'go',
        size: 120,
        modifiedAt: 1,
        indexedAt: 1,
        nodeCount: 2,
      };
      const fileOther: FileRecord = {
        path: 'other.go',
        contentHash: 'h-other-1',
        language: 'go',
        size: 80,
        modifiedAt: 1,
        indexedAt: 1,
        nodeCount: 1,
      };

      const bundleSvc = {
        nodes: [n1v1, n1v2, n2],
        edges: [e1First, e1Dup],
        refs: [dupRef, { ...dupRef }, otherRef],
        file: fileSvc,
      };
      const bundleOther = {
        nodes: [n3],
        edges: [
          {
            source: 'fn:idem:3',
            target: 'fn:idem:1',
            kind: 'calls' as const,
            line: 2,
            column: 2,
            provenance: 'tree-sitter' as const,
          },
        ],
        refs: [],
        file: fileOther,
      };

      await gStore.storeFileBundles([bundleSvc]);
      expect(await gStore.getNodeAndEdgeCount()).toEqual({ nodes: 2, edges: 1 });
      expect(await gStore.getUnresolvedReferencesCount()).toBe(3);

      // Identical replay + partially overlapping batch (`svc.go` + new `other.go`):
      await gStore.storeFileBundles([bundleSvc]);
      expect(await gStore.getUnresolvedReferencesCount()).toBe(3);
      await gStore.storeFileBundles([bundleSvc, bundleOther]);
      expect(await gStore.getNodeAndEdgeCount()).toEqual({ nodes: 3, edges: 2 });
      expect(await gStore.getUnresolvedReferencesCount()).toBe(3);
      expect((await gStore.getNodeById('fn:idem:1'))?.docstring).toBe('v2-winner');

      // 2. `insertEdges` intra-batch duplicates + overlapping batch replay:
      const extraEdgeA: Edge = {
        source: 'fn:idem:2',
        target: 'fn:idem:3',
        kind: 'calls',
        line: 12,
        column: 4,
        provenance: 'tree-sitter',
        sourceFilePath: 'svc.go',
      };
      const extraEdgeB: Edge = {
        source: 'fn:idem:3',
        target: 'fn:idem:2',
        kind: 'calls',
        line: 4,
        column: 2,
        provenance: 'tree-sitter',
        sourceFilePath: 'other.go',
      };
      expect(await gStore.insertEdges([extraEdgeA, { ...extraEdgeA }])).toBe(1);
      expect(await gStore.insertEdges([extraEdgeA, extraEdgeB])).toBe(2);
      expect(await gStore.getNodeAndEdgeCount()).toEqual({ nodes: 3, edges: 4 });

      // 3. `putFileContents` intra-batch duplicate `path` (last wins) + overlapping replay:
      await gStore.putFileContents([
        { path: 'svc.go', content: 'package svc // stale\n', contentHash: 'h-svc-1' },
        { path: 'svc.go', content: 'package svc // winner\n', contentHash: 'h-svc-1' },
      ]);
      await gStore.putFileContents([
        { path: 'svc.go', content: 'package svc // winner\n', contentHash: 'h-svc-1' },
        { path: 'other.go', content: 'package other // ok\n', contentHash: 'h-other-1' },
      ]);
      const bodies = await gStore.getFileContents(['svc.go', 'other.go']);
      expect(bodies.get('svc.go')).toBe('package svc // winner\n');
      expect(bodies.get('other.go')).toBe('package other // ok\n');

      // 4. `RegistryStore.pushFileBundles` intra-batch duplicates (duplicate file bundle path,
      //    duplicate defs/refs PKs within an oversized split bundle under `SPANNERCG_REGISTRY_MAX_GROUP_MODS=100`
      //    & `SPANNERCG_REGISTRY_GROUPS=1`, and simultaneous `bundles` + `removed` overlap) + partial replay!
      process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS = '100';
      process.env.SPANNERCG_REGISTRY_GROUPS = '1';
      await rStore.ensureRepo('acme/idem-reg', { graphDatabase: 'cg-idem-reg' });

      const sharedDefHash = makeHash32(701);
      const sharedRefHash = makeHash32(801);
      const bundleRegV1: RegistryFileBundle = {
        path: 'svc.go',
        fingerprint: 'fp-svc-old',
        defs: [
          {
            symbolHash: sharedDefHash,
            symbolNorm: 'svc.OldWinner',
            symbolFull: 'scip-go gomod svc 1 svc/OldWinner().',
            nodeId: 'fn:old',
            kind: 'function',
          },
        ],
        refs: [],
      };
      // Oversized bundle (>100 estMods) for the SAME `svc.go` containing intra-bundle duplicate
      // `sharedDefHash` and `sharedRefHash` separated across multiple sub-groups!
      const extraDefs = Array.from({ length: 10 }, (_, i) => ({
        symbolHash: makeHash32(710 + i),
        symbolNorm: `svc.Extra_${i}`,
        symbolFull: `scip-go gomod svc 1 svc/Extra_${i}().`,
        nodeId: `fn:extra:${i}`,
        kind: 'function',
      }));
      const bundleRegV2: RegistryFileBundle = {
        path: 'svc.go',
        fingerprint: 'fp-svc-final',
        defs: [
          {
            symbolHash: sharedDefHash,
            symbolNorm: 'svc.EarlyDraft',
            symbolFull: 'scip-go gomod svc 1 svc/EarlyDraft().',
            nodeId: 'fn:early',
            kind: 'function',
          },
          ...extraDefs,
          {
            symbolHash: sharedDefHash,
            symbolNorm: 'svc.FinalWinner',
            symbolFull: 'scip-go gomod svc 1 svc/FinalWinner().',
            nodeId: 'fn:final',
            kind: 'function',
          },
        ],
        refs: [
          {
            symbolHash: sharedRefHash,
            symbolNorm: 'client.Dial',
            symbolFull: 'scip-go gomod ext 1 client/Dial().',
            edgeKind: 'calls',
            nodeId: 'fn:caller:1',
            occCount: 1,
            firstLine: 4,
          },
          {
            symbolHash: sharedRefHash,
            symbolNorm: 'client.Dial',
            symbolFull: 'scip-go gomod ext 1 client/Dial().',
            edgeKind: 'calls',
            nodeId: 'fn:caller:final',
            occCount: 5,
            firstLine: 9,
          },
        ],
      };

      await rStore.pushFileBundles(
        'acme/idem-reg',
        [bundleRegV1, bundleRegV2],
        ['svc.go', 'nonexistent.go', 'nonexistent.go'],
        { defKeys: new Map(), refKeys: new Map() }
      );

      expect((await rStore.getRegistryFiles('acme/idem-reg')).get('svc.go')).toBe('fp-svc-final');
      expect(await rStore.countRepoData('acme/idem-reg')).toEqual({
        files: 1,
        defs: 11, // 10 extraDefs + 1 deduplicated sharedDefHash
        refs: 1, // 1 deduplicated sharedRefHash
        jobs: 0,
      });
      const defCheck = await rStore.lookupSymbol(sharedDefHash);
      expect(defCheck.defs).toHaveLength(1);
      expect(defCheck.defs[0]!.symbolNorm).toBe('svc.FinalWinner');
      expect(defCheck.defs[0]!.nodeId).toBe('fn:final');

      const refCheck = await rStore.lookupSymbol(sharedRefHash);
      expect(refCheck.refs).toHaveLength(1);
      expect(refCheck.refs[0]!.occCount).toBe(5);
      expect(refCheck.refs[0]!.nodeId).toBe('fn:caller:final');

      // Partially overlapping replay (`svc.go` replayed + `other.go` added):
      const existingKeys = await rStore.getExistingSymbolKeys('acme/idem-reg', [
        'svc.go',
        'other.go',
      ]);
      const bundleOtherReg: RegistryFileBundle = {
        path: 'other.go',
        fingerprint: 'fp-other-1',
        defs: [
          {
            symbolHash: makeHash32(950),
            symbolNorm: 'other.Helper',
            symbolFull: 'scip-go gomod svc 1 other/Helper().',
            nodeId: 'fn:other:1',
            kind: 'function',
          },
        ],
        refs: [],
      };
      await rStore.pushFileBundles(
        'acme/idem-reg',
        [bundleRegV2, bundleOtherReg],
        [],
        existingKeys
      );
      expect(await rStore.countRepoData('acme/idem-reg')).toEqual({
        files: 2,
        defs: 12,
        refs: 1,
        jobs: 0,
      });
    } finally {
      if (savedMaxMods === undefined) delete process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS;
      else process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS = savedMaxMods;
      if (savedGroups === undefined) delete process.env.SPANNERCG_REGISTRY_GROUPS;
      else process.env.SPANNERCG_REGISTRY_GROUPS = savedGroups;
      await gStore.close().catch(() => undefined);
      await rStore.close().catch(() => undefined);
    }
  }, 180_000);

  it('heals Stage-1 un-receipted crash orphans (empty-files Slab-0 AND mid-push un-receipted file + legacy UUID ref) and restores cross-file edges on stale-job takeover plannedHeal', async () => {
    // Part A: Stage-1 un-receipted crash & orphan healing (`T4 + F6` parity)
    const dirA = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-stage1-heal-'));
    const cfgStage1 = graphCfg('stage1-heal');
    const storeStage1 = await SpannerStore.create(cfgStage1);
    const qSchema = quotePgSchema(cfgStage1.database);

    try {
      fs.writeFileSync(
        path.join(dirA, 'alpha.go'),
        ['package main', 'import "ext/rpc"', 'func OldAlpha() {', '  rpc.Send("v1")', '}'].join(
          '\n'
        )
      );
      fs.writeFileSync(
        path.join(dirA, 'beta.go'),
        [
          'package main',
          'import "ext/rpc"',
          'func Beta() {',
          '  rpc.Recv()',
          '  OldAlpha()',
          '}',
        ].join('\n')
      );

      const cg = await CodeGraph.init(dirA, { index: false });
      await cg.indexAll();
      const queries = (cg as unknown as { queries: QueryBuilder }).queries;
      const raw = (queries as unknown as { db: Parameters<typeof pushGraphToSpanner>[0]['raw'] })
        .db;

      // Simulate a crash right after Slab-0 Stage 1 (`nodes` + legacy random-UUID
      // `unresolved_refs` landed on PostgreSQL, `files` table has ZERO rows!).
      const oldAlphaNodes = queries.getNodesByFile('alpha.go');
      const pool = createScopedPgPool(pgEnv.appUrl, { max: 1 });
      try {
        for (const n of oldAlphaNodes) {
          await pool.query(
            `INSERT INTO ${qSchema}.nodes (
               id, kind, name, qualified_name, file_path, language,
               start_line, end_line, start_column, end_column,
               is_exported, is_async, is_static, is_abstract, file_seq, updated_at
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true, false, false, false, 0, 1)`,
            [
              n.id,
              n.kind,
              n.name,
              n.qualifiedName,
              n.filePath,
              n.language,
              n.startLine,
              n.endLine,
              n.startColumn,
              n.endColumn,
            ]
          );
        }
        await pool.query(
          `INSERT INTO ${qSchema}.unresolved_refs (
             ref_id, seq, from_node_id, reference_name, reference_kind,
             line, col, file_path, language, status, name_tail
           )
           VALUES ($1, 0, $2, 'rpc.ObsoleteGhostCall', 'call', 4, 3, 'alpha.go', 'go', 'pending', '')`,
          ['legacy-random-uuid-0000-000000000001', oldAlphaNodes[0]!.id]
        );
      } finally {
        await pool.end();
      }

      expect((await storeStage1.getAllFiles()).length).toBe(0);
      expect(await storeStage1.hasAnyGraphRows()).toBe(true);

      // Rename OldAlpha -> NewAlpha locally before recovery push
      fs.writeFileSync(
        path.join(dirA, 'alpha.go'),
        ['package main', 'import "ext/rpc"', 'func NewAlpha() {', '  rpc.Send("v2")', '}'].join(
          '\n'
        )
      );
      fs.writeFileSync(
        path.join(dirA, 'beta.go'),
        [
          'package main',
          'import "ext/rpc"',
          'func Beta() {',
          '  rpc.Recv()',
          '  NewAlpha()',
          '}',
        ].join('\n')
      );
      await cg.sync();

      await pushGraphToSpanner({ raw, queries, store: storeStage1, projectRoot: dirA });

      const localStats1 = await cg.getStats();
      const localUnres1 = (
        raw.prepare('SELECT COUNT(*) AS n FROM unresolved_refs').all() as Array<{ n: number }>
      )[0]!.n;
      expect((await storeStage1.getAllFiles()).length).toBe(localStats1.fileCount);
      expect(await storeStage1.getNodeAndEdgeCount()).toEqual({
        nodes: localStats1.nodeCount,
        edges: localStats1.edgeCount,
      });
      expect(await storeStage1.getUnresolvedReferencesCount()).toBe(localUnres1);
      expect(await storeStage1.getNodesByName('OldAlpha')).toEqual([]);

      // Mid-push un-receipted orphan cleanup when `files` table already has rows (`gamma.go`):
      fs.writeFileSync(
        path.join(dirA, 'gamma.go'),
        ['package main', 'import "ext/rpc"', 'func Gamma() { rpc.Ping() }'].join('\n')
      );
      await cg.sync();
      const gammaNodes = queries.getNodesByFile('gamma.go');
      const pool2 = createScopedPgPool(pgEnv.appUrl, { max: 1 });
      try {
        await pool2.query(
          `INSERT INTO ${qSchema}.nodes (
             id, kind, name, qualified_name, file_path, language,
             start_line, end_line, start_column, end_column,
             is_exported, is_async, is_static, is_abstract, file_seq, updated_at
           )
           VALUES ($1, $2, $3, $4, 'gamma.go', 'go', $5, $6, $7, $8, true, false, false, false, 0, 1)`,
          [
            gammaNodes[0]!.id,
            gammaNodes[0]!.kind,
            gammaNodes[0]!.name,
            gammaNodes[0]!.qualifiedName,
            gammaNodes[0]!.startLine,
            gammaNodes[0]!.endLine,
            gammaNodes[0]!.startColumn,
            gammaNodes[0]!.endColumn,
          ]
        );
        await pool2.query(
          `INSERT INTO ${qSchema}.unresolved_refs (
             ref_id, seq, from_node_id, reference_name, reference_kind,
             line, col, file_path, language, status, name_tail
           )
           VALUES ($1, 99, $2, 'rpc.GhostGamma', 'call', 1, 1, 'gamma.go', 'go', 'pending', '')`,
          ['legacy-random-uuid-0000-000000000002', gammaNodes[0]!.id]
        );
      } finally {
        await pool2.end();
      }

      await pushGraphToSpanner({ raw, queries, store: storeStage1, projectRoot: dirA });
      const localStats2 = await cg.getStats();
      const localUnres2 = (
        raw.prepare('SELECT COUNT(*) AS n FROM unresolved_refs').all() as Array<{ n: number }>
      )[0]!.n;
      expect(await storeStage1.getNodeAndEdgeCount()).toEqual({
        nodes: localStats2.nodeCount,
        edges: localStats2.edgeCount,
      });
      expect(await storeStage1.getUnresolvedReferencesCount()).toBe(localUnres2);
      cg.destroy();
    } finally {
      await storeStage1.close().catch(() => undefined);
      fs.rmSync(dirA, { recursive: true, force: true });
    }

    // Part B: Stale-job takeover `plannedHeal` restores incoming cross-file edges
    //         from BOTH unchanged (`b.ts`) and changed-in-successor (`c.ts`) files!
    const dirB = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-heal-edges-'));
    const gCfgHeal = graphCfg('planned-heal-g');
    const rCfgHeal = regCfg('planned-heal-r');
    const gStoreHeal = await SpannerStore.create(gCfgHeal);
    const rStoreHeal = await RegistryStore.create(rCfgHeal);

    const ENV_KEYS = [
      'SPANNERCG_BACKEND',
      'SPANNERCG_POSTGRES_URL',
      'SPANNERCG_SPANNER_BACKEND',
      'SPANNERCG_SPANNER_DATABASE',
      'SPANNERCG_SPANNER_ENDPOINT',
      'SPANNERCG_REGISTRY_DATABASE',
      'SPANNERCG_REGISTRY_REPO_ID',
      'SPANNERCG_JOB_TTL_MS',
    ] as const;
    const savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));

    try {
      fs.writeFileSync(
        path.join(dirB, 'a.ts'),
        'export function targetFn(): number {\n  return 1;\n}\n'
      );
      fs.writeFileSync(
        path.join(dirB, 'b.ts'),
        "import { targetFn } from './a';\nexport function unchangedCaller(): number {\n  return targetFn();\n}\n"
      );
      fs.writeFileSync(
        path.join(dirB, 'c.ts'),
        "import { targetFn } from './a';\nexport function changedCaller(): number {\n  return targetFn();\n}\n"
      );

      delete process.env.SPANNERCG_BACKEND;
      delete process.env.SPANNERCG_SPANNER_ENDPOINT;
      process.env.SPANNERCG_SPANNER_BACKEND = 'postgres';
      process.env.SPANNERCG_POSTGRES_URL = pgEnv.appUrl;
      process.env.SPANNERCG_SPANNER_DATABASE = gCfgHeal.database;
      process.env.SPANNERCG_REGISTRY_DATABASE = rCfgHeal.database;
      process.env.SPANNERCG_REGISTRY_REPO_ID = 'org/heal-edges';
      process.env.SPANNERCG_JOB_TTL_MS = '5000';

      const cg = await CodeGraph.init(dirB, { index: false });
      await cg.indexAll();
      await cg.pushToSpanner();

      // Simulate an interrupted incremental push that planned ONLY ['a.ts'] in PUSH_GRAPH
      const ledger = new JobLedger(rStoreHeal, 5_000);
      const claim = await ledger.claim({
        repoId: 'org/heal-edges',
        jobId: newJobId(),
        kind: 'sync',
        targetSha: null,
        artifactCarried: false,
      });
      expect(claim.claimed).toBe(true);
      if (!claim.claimed) throw new Error('expected claim');
      expect(await ledger.persistPlannedFiles(claim.handle, ['a.ts'])).toBe(true);
      expect(await ledger.transition(claim.handle, 'PENDING', 'PUSH_GRAPH', 'planned 1')).toBe(
        true
      );

      // Let 5s TTL expire, edit `c.ts`, sync locally, and run takeover `pushToSpanner()`
      await new Promise((r) => setTimeout(r, 5_500));
      fs.appendFileSync(path.join(dirB, 'c.ts'), '// successor edit\n');
      await cg.sync();
      await cg.pushToSpanner();

      const localStats = await cg.getStats();
      expect(await gStoreHeal.getNodeAndEdgeCount()).toEqual({
        nodes: localStats.nodeCount,
        edges: localStats.edgeCount,
      });

      const targetNodes = await gStoreHeal.getNodesByName('targetFn');
      const fnNode = targetNodes.find((n) => n.kind === 'function')!;
      const incoming = await gStoreHeal.getEdgesForNodes([fnNode.id], 'incoming');
      const incomingCallEdges = incoming.filter((e) => e.kind === 'calls');
      expect(incomingCallEdges).toHaveLength(2);
      cg.destroy();
    } finally {
      for (const k of ENV_KEYS) {
        if (savedEnv[k] === undefined) delete process.env[k];
        else process.env[k] = savedEnv[k];
      }
      await gStoreHeal.close().catch(() => undefined);
      await rStoreHeal.close().catch(() => undefined);
      fs.rmSync(dirB, { recursive: true, force: true });
    }

    // Part C: Registry receipt-last multi-group split crash recovery (`F4(b)` parity):
    //         mid-push failure leaves `__pending__` sentinel, retry converges & shrinks
    //         stale keys, and a deleted pending file purges all partial def/ref rows!
    const rStoreF4b = await RegistryStore.create(regCfg('f4b-sentinel'));
    const savedMaxMods = process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS;
    try {
      await rStoreF4b.ensureRepo('org/f4b', { graphDatabase: 'cg-f4b' });
      await rStoreF4b.ensureRepo('org/f4b-del', { graphDatabase: 'cg-f4b-del' });
      process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS = '100';

      const mkSplitBundle = (defCount: number, refCount: number, fp: string): RegistryFileBundle => ({
        path: 'generated.ts',
        fingerprint: fp,
        defs: Array.from({ length: defCount }, (_, i) => ({
          symbolHash: makeHash32(50_000 + i),
          symbolNorm: `gen.fn_${i}`,
          symbolFull: `scip-ts npm gen 1 generated.ts/fn_${i}().`,
          nodeId: `fn:gen:${i}`,
          kind: 'function',
        })),
        refs: Array.from({ length: refCount }, (_, i) => ({
          symbolHash: makeHash32(60_000 + i),
          symbolNorm: `ext.call_${i}`,
          symbolFull: `scip-ts npm ext 1 ext.ts/call_${i}().`,
          edgeKind: 'calls',
          nodeId: `fn:gen:${i}`,
          occCount: 1,
          firstLine: i + 1,
        })),
      });

      // (1) Fail after request 2 (`__pending__` sentinel + preReceiptDataGroups committed, final receipt un-written)
      process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER = '2';
      await expect(
        rStoreF4b.pushFileBundles(
          'org/f4b',
          [mkSplitBundle(15, 10, 'fp-gen-v1')],
          [],
          { defKeys: new Map(), refKeys: new Map() }
        )
      ).rejects.toThrow(/SPANNERCG_TEST_REGISTRY_FAIL_AFTER tripped/);
      delete process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;
      expect((await rStoreF4b.getRegistryFiles('org/f4b')).get('generated.ts')).toBe('__pending__');

      // (2) Retry heals completely and stamps final receipt
      const exist1 = await rStoreF4b.getExistingSymbolKeys('org/f4b', ['generated.ts']);
      await rStoreF4b.pushFileBundles('org/f4b', [mkSplitBundle(15, 10, 'fp-gen-v1')], [], exist1);
      expect((await rStoreF4b.getRegistryFiles('org/f4b')).get('generated.ts')).toBe('fp-gen-v1');
      expect(await rStoreF4b.countRepoData('org/f4b')).toEqual({
        files: 1,
        defs: 15,
        refs: 10,
        jobs: 0,
      });

      // (3) Shrink file to 6 defs + 3 refs -> stale keys deleted cleanly
      const exist2 = await rStoreF4b.getExistingSymbolKeys('org/f4b', ['generated.ts']);
      await rStoreF4b.pushFileBundles('org/f4b', [mkSplitBundle(6, 3, 'fp-gen-v2')], [], exist2);
      expect(await rStoreF4b.countRepoData('org/f4b')).toEqual({
        files: 1,
        defs: 6,
        refs: 3,
        jobs: 0,
      });

      // (4) Crash on brand-new oversized file (`org/f4b-del`), then remove file -> purges all partial rows
      process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER = '2';
      await expect(
        rStoreF4b.pushFileBundles(
          'org/f4b-del',
          [mkSplitBundle(12, 8, 'fp-eph')],
          [],
          { defKeys: new Map(), refKeys: new Map() }
        )
      ).rejects.toThrow(/SPANNERCG_TEST_REGISTRY_FAIL_AFTER tripped/);
      delete process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;
      expect((await rStoreF4b.getRegistryFiles('org/f4b-del')).get('generated.ts')).toBe(
        '__pending__'
      );
      const existDel = await rStoreF4b.getExistingSymbolKeys('org/f4b-del', ['generated.ts']);
      await rStoreF4b.pushFileBundles('org/f4b-del', [], ['generated.ts'], existDel);
      expect(await rStoreF4b.countRepoData('org/f4b-del')).toEqual({
        files: 0,
        defs: 0,
        refs: 0,
        jobs: 0,
      });
    } finally {
      delete process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;
      if (savedMaxMods === undefined) delete process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS;
      else process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS = savedMaxMods;
      await rStoreF4b.close().catch(() => undefined);
    }
  }, 180_000);
});

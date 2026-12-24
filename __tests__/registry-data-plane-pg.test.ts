/**
 * PostgreSQL Parity Port of `__tests__/registry-data-plane-omni.test.ts`
 * (`REQ-PAR-01`, `REQ-PAR-05`, `REQ-PAR-06`, `REQ-AWS-01..02`).
 *
 * Verifies the registry data plane against live PostgreSQL with zero ledger
 * coordination (invariant 1):
 *   - Cross-repo `symbol_defs` / `symbol_refs` lookups across multiple repos;
 *   - Receipt-driven convergence (re-pushing unchanged files is a zero-write no-op);
 *   - Dangling-def removal when a symbol is deleted from a source file;
 *   - Mid-push crash healing (`SPANNERCG_TEST_REGISTRY_FAIL_AFTER`) bounded by receipts;
 *   - Oversized file `PENDING_RECEIPT_FINGERPRINT` (`__pending__`) two-phase sentinel
 *     crash recovery (both retained-file heal AND deleted-file orphan purge);
 *   - Idempotent replay, NUL-byte stripping, >2,500-byte B-tree covering-index
 *     clamping (`defs_by_symbol` / `refs_by_symbol`), and concurrent batch writes.
 */

import { it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CodeGraph } from '../src/index';
import { SpannerBackendError } from '../src/errors';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import {
  PENDING_RECEIPT_FINGERPRINT,
  RegistryStore,
} from '../src/registry/registry-store';
import { pushRegistry } from '../src/registry/registry-push';
import { parseScipSymbol, symbolHash } from '../src/registry/symbol-parser';
import type { QueryBuilder } from '../src/db/queries';
import { describePg, requirePg, type PgTestEnvironment } from './helpers/pg-test-env';

let pgEnv!: PgTestEnvironment;

beforeAll(async () => {
  pgEnv = await requirePg();
  await initGrammars();
  await loadAllGrammars();
});

// ---- minimal SCIP proto3 writer (mirrors registry-data-plane-omni.test.ts) ----
function varint(n: number): number[] {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    out.push(b);
  } while (n > 0);
  return out;
}
function field(num: number, wt: number): number[] {
  return varint((num << 3) | wt);
}
function lenDelim(num: number, payload: number[]): number[] {
  return [...field(num, 2), ...varint(payload.length), ...payload];
}
function str(num: number, s: string): number[] {
  return lenDelim(num, [...Buffer.from(s, 'utf8')]);
}
function vint(num: number, n: number): number[] {
  return [...field(num, 0), ...varint(n)];
}
function occ(line: number, symbol: string, roles = 0): number[] {
  return lenDelim(2, [
    ...lenDelim(8, [...vint(1, line), ...vint(2, 0), ...vint(3, 5)]),
    ...str(2, symbol),
    ...(roles ? vint(3, roles) : []),
  ]);
}
function doc(relPath: string, parts: number[][]): number[] {
  return lenDelim(2, [...str(1, relPath), ...parts.flat()]);
}

const UTIL = 'scip-x npm shared 1.0 `shared`/util().';
const UTIL_HASH = symbolHash(parseScipSymbol(UTIL)!.symbolNorm);

function writeRepoA(dir: string, withUtil: boolean): string {
  fs.writeFileSync(
    path.join(dir, 'a.ts'),
    withUtil
      ? "export function util(): string {\n  return 'u';\n}\nexport function other(): string {\n  return 'o';\n}\n"
      : "export function other(): string {\n  return 'o';\n}\n"
  );
  const scip = Buffer.from([...doc('a.ts', withUtil ? [occ(0, UTIL, 1)] : [])]);
  const p = path.join(dir, 'index.scip');
  fs.writeFileSync(p, scip);
  return p;
}

function writeRepoB(dir: string): string {
  fs.writeFileSync(
    path.join(dir, 'b0.ts'),
    "export function useUtil(): string {\n  return 'x';\n}\n"
  );
  fs.writeFileSync(
    path.join(dir, 'b1.ts'),
    "export function m1(): string {\n  return 'y';\n}\n"
  );
  fs.writeFileSync(
    path.join(dir, 'b2.ts'),
    "export function m2(): string {\n  return 'z';\n}\n"
  );
  const scip = Buffer.from([
    ...doc('b0.ts', [occ(1, UTIL), occ(1, UTIL)]),
    ...doc('b1.ts', []),
    ...doc('b2.ts', []),
  ]);
  const p = path.join(dir, 'index.scip');
  fs.writeFileSync(p, scip);
  return p;
}

describePg('registry data plane against live PostgreSQL (invariant-1 suite)', () => {
  it('cross-repo lookups, convergence, dangling-def removal, F4 heal, replay, and no-scip repo', async () => {
    const dirA = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-reg-a-'));
    const dirB = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-reg-b-'));
    const dirC = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-reg-c-'));
    const cfg = {
      backend: 'postgres' as const,
      instance: 'postgres',
      database: `reg-dp-${process.pid % 10000}`,
      postgresUrl: pgEnv.appUrl,
    };
    const scipA = writeRepoA(dirA, true);
    const scipB = writeRepoB(dirB);
    fs.writeFileSync(
      path.join(dirC, 'c.ts'),
      'export function lonely(): number {\n  return 1;\n}\n'
    );

    const cgA = await CodeGraph.init(dirA, { index: false });
    const cgB = await CodeGraph.init(dirB, { index: false });
    const cgC = await CodeGraph.init(dirC, { index: false });
    let store: RegistryStore | null = null;

    const ctx = (cg: CodeGraph) => {
      const queries = (cg as unknown as { queries: QueryBuilder }).queries;
      const raw = (
        queries as unknown as {
          db: { prepare(sql: string): { all(...a: unknown[]): unknown[] } };
        }
      ).db;
      return { queries, raw };
    };

    try {
      await cgA.indexAll({ scipIndexPath: scipA });
      await cgB.indexAll({ scipIndexPath: scipB });
      await cgC.indexAll();
      store = await RegistryStore.create(cfg);

      // (a) Push both repos into ONE PostgreSQL registry schema; cross-repo lookups connect.
      const a1 = await pushRegistry({
        ...ctx(cgA),
        store,
        repoId: 'repoA',
        graphDatabase: 'cg-a',
      });
      expect(a1.filesPushed).toBe(1);
      expect(a1.defRows).toBeGreaterThanOrEqual(1);

      const b1 = await pushRegistry({
        ...ctx(cgB),
        store,
        repoId: 'repoB',
        graphDatabase: 'cg-b',
      });
      expect(b1.filesPushed).toBe(3);
      expect(b1.refRows).toBe(1);

      const found = await store.lookupSymbol(UTIL_HASH);
      expect(found.defs).toHaveLength(1);
      expect(found.defs[0]!.repoId).toBe('repoA');
      expect(found.defs[0]!.filePath).toBe('a.ts');
      expect(found.defs[0]!.nodeId).toMatch(/^function:/);
      expect(found.refs).toHaveLength(1);
      expect(found.refs[0]!.repoId).toBe('repoB');
      expect(found.refs[0]!.occCount).toBe(2);

      // (b) Convergence: re-push both -> zero work.
      expect(
        (await pushRegistry({ ...ctx(cgA), store, repoId: 'repoA', graphDatabase: 'cg-a' }))
          .filesPushed
      ).toBe(0);
      expect(
        (await pushRegistry({ ...ctx(cgB), store, repoId: 'repoB', graphDatabase: 'cg-b' }))
          .filesPushed
      ).toBe(0);

      // (c) Dangling-defs regression: repoA drops util; its def row must go.
      writeRepoA(dirA, false);
      await cgA.sync({ scipIndexPath: path.join(dirA, 'index.scip') });
      const a2 = await pushRegistry({
        ...ctx(cgA),
        store,
        repoId: 'repoA',
        graphDatabase: 'cg-a',
      });
      expect(a2.filesPushed).toBe(1);
      const afterDrop = await store.lookupSymbol(UTIL_HASH);
      expect(afterDrop.defs).toHaveLength(0);
      expect(afterDrop.refs).toHaveLength(1);

      // (d) F4 shape: crash mid-registry-push, receipts bound the remainder.
      writeRepoB(dirB);
      fs.appendFileSync(path.join(dirB, 'b0.ts'), '// v2\n');
      fs.appendFileSync(path.join(dirB, 'b1.ts'), '// v2\n');
      fs.appendFileSync(path.join(dirB, 'b2.ts'), '// v2\n');
      await cgB.sync({ scipIndexPath: scipB });
      process.env.SPANNERCG_REGISTRY_GROUPS = '1';
      process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER = '1';
      await expect(
        pushRegistry({ ...ctx(cgB), store, repoId: 'repoB', graphDatabase: 'cg-b' })
      ).rejects.toThrow(/FAIL_AFTER tripped/);
      delete process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;

      const heal = await pushRegistry({
        ...ctx(cgB),
        store,
        repoId: 'repoB',
        graphDatabase: 'cg-b',
      });
      expect(heal.filesPushed).toBeGreaterThanOrEqual(1);
      expect(heal.filesPushed).toBeLessThanOrEqual(2);
      delete process.env.SPANNERCG_REGISTRY_GROUPS;

      expect(
        (await pushRegistry({ ...ctx(cgB), store, repoId: 'repoB', graphDatabase: 'cg-b' }))
          .filesPushed
      ).toBe(0);
      const postHeal = await store.lookupSymbol(UTIL_HASH);
      expect(postHeal.refs).toHaveLength(1);
      expect(postHeal.refs[0]!.occCount).toBe(2);

      // (e) Receipt wall count verification + file removal cleanup.
      expect((await store.getRegistryFiles('repoB')).size).toBe(3);
      fs.rmSync(path.join(dirB, 'b2.ts'));
      await cgB.sync({ scipIndexPath: scipB });
      const bRemoved = await pushRegistry({
        ...ctx(cgB),
        store,
        repoId: 'repoB',
        graphDatabase: 'cg-b',
      });
      expect(bRemoved.filesRemoved).toBe(1);
      expect((await store.getRegistryFiles('repoB')).size).toBe(2);

      // (f) Artifact-less repo: receipts land, zero symbol rows, converges.
      const c1 = await pushRegistry({
        ...ctx(cgC),
        store,
        repoId: 'repoC',
        graphDatabase: 'cg-c',
      });
      expect(c1.filesPushed).toBe(1);
      expect(c1.defRows).toBe(0);
      expect(c1.refRows).toBe(0);
      expect(
        (await pushRegistry({ ...ctx(cgC), store, repoId: 'repoC', graphDatabase: 'cg-c' }))
          .filesPushed
      ).toBe(0);
    } finally {
      delete process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;
      delete process.env.SPANNERCG_REGISTRY_GROUPS;
      await store?.dropDatabase().catch(() => undefined);
      await store?.close().catch(() => undefined);
      for (const cg of [cgA, cgB, cgC]) cg.destroy();
      for (const d of [dirA, dirB, dirC]) fs.rmSync(d, { recursive: true, force: true });
    }
  }, 240_000);

  it('enforces PENDING_RECEIPT_FINGERPRINT two-phase crash safety, beforeRequest fencing, >2,500-byte symbolNorm clamping, NUL stripping, and concurrent batch writes', async () => {
    const cfg = {
      backend: 'postgres' as const,
      instance: 'postgres',
      database: `reg-2ph-${process.pid % 10000}`,
      postgresUrl: pgEnv.appUrl,
    };
    const store = await RegistryStore.create(cfg);
    const mkHash = (n: number): Buffer => {
      const b = Buffer.alloc(32, 0);
      b.writeUInt32BE(n, 28);
      return b;
    };

    try {
      await store.ensureRepo('org/oversized', { graphDatabase: 'cg-oversized' });
      await store.ensureRepo('org/concurrent-a', { graphDatabase: 'cg-conc-a' });
      await store.ensureRepo('org/concurrent-b', { graphDatabase: 'cg-conc-b' });

      // Force oversized file group splitting (`MAX_GROUP_MODS = 100`)
      process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS = '100';

      // Seed initial 6 defs and 4 refs on `zz_gen.go`
      const seedDefs = Array.from({ length: 6 }, (_, i) => ({
        symbolHash: mkHash(i),
        symbolNorm: `go:mod:pkg/Seed${i}#`,
        symbolFull: `scip-go gomod mod v1 pkg/Seed${i}#`,
        nodeId: `function:${String(i).padStart(32, '0')}`,
        kind: 'function',
      }));
      const seedRefs = Array.from({ length: 4 }, (_, i) => ({
        symbolHash: mkHash(100 + i),
        symbolNorm: `go:mod:pkg/SeedRef${i}#`,
        symbolFull: `scip-go gomod mod v1 pkg/SeedRef${i}#`,
        edgeKind: 'calls',
        nodeId: `function:${String(i).padStart(32, '0')}`,
        occCount: 1,
        firstLine: i + 1,
      }));
      await store.pushFileBundles(
        'org/oversized',
        [{ path: 'zz_gen.go', fingerprint: 'fp-seed', defs: seedDefs, refs: seedRefs }],
        [],
        { defKeys: new Map(), refKeys: new Map() }
      );

      // Next version has 14 defs (3..16, retiring 0..2) and 10 refs (2..11, retiring 0..1),
      // including embedded NUL bytes and a >2,500-byte template symbolNorm!
      const hugeTemplateNorm = `cpp:mod:ns/${'TemplateArg_'.repeat(240)}\u0000Tail#`;
      const nextDefs = Array.from({ length: 14 }, (_, idx) => {
        const n = idx + 3;
        return {
          symbolHash: mkHash(n),
          symbolNorm: idx === 0 ? hugeTemplateNorm : `go:mod:pkg/Sym${n}\u0000#`,
          symbolFull: `scip-go gomod mod v1 pkg/Sym${n}\u0000#`,
          nodeId: `function:${String(n).padStart(32, '0')}`,
          kind: 'function',
        };
      });
      const nextRefs = Array.from({ length: 10 }, (_, idx) => {
        const n = idx + 2;
        return {
          symbolHash: mkHash(100 + n),
          symbolNorm: idx === 0 ? hugeTemplateNorm : `go:mod:pkg/Ref${n}#`,
          symbolFull: `scip-go gomod mod v1 pkg/Ref${n}#`,
          edgeKind: 'calls',
          nodeId: `function:${String(n).padStart(32, '0')}`,
          occCount: 2,
          firstLine: n,
        };
      });

      const existing1 = await store.getExistingSymbolKeys('org/oversized', ['zz_gen.go']);
      expect(existing1.defKeys.get('zz_gen.go')).toHaveLength(6);
      expect(existing1.refKeys.get('zz_gen.go')).toHaveLength(4);

      // 1. Crash after request 2 (sentinel `__pending__` + split data chunks committed, final receipt NOT written):
      process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER = '2';
      await expect(
        store.pushFileBundles(
          'org/oversized',
          [{ path: 'zz_gen.go', fingerprint: 'fp-v2', defs: nextDefs, refs: nextRefs }],
          [],
          existing1
        )
      ).rejects.toThrow(/SPANNERCG_TEST_REGISTRY_FAIL_AFTER tripped after 2 requests/);
      delete process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;

      const receiptsMidCrash = await store.getRegistryFiles('org/oversized');
      expect(receiptsMidCrash.get('zz_gen.go')).toBe(PENDING_RECEIPT_FINGERPRINT);

      // 2. Re-run heals cleanly to `fp-v2` with retired keys 0..2 gone and >2,500-byte symbolNorm clamped safely
      const existing2 = await store.getExistingSymbolKeys('org/oversized', ['zz_gen.go']);
      let beforeReqCalls = 0;
      await store.pushFileBundles(
        'org/oversized',
        [{ path: 'zz_gen.go', fingerprint: 'fp-v2', defs: nextDefs, refs: nextRefs }],
        [],
        existing2,
        async () => {
          beforeReqCalls++;
        }
      );
      expect(beforeReqCalls).toBeGreaterThanOrEqual(3);
      expect((await store.getRegistryFiles('org/oversized')).get('zz_gen.go')).toBe('fp-v2');
      expect((await store.lookupSymbol(mkHash(0))).defs).toHaveLength(0);
      const hugeLookup = await store.lookupSymbol(mkHash(3));
      expect(hugeLookup.defs).toHaveLength(1);
      expect(hugeLookup.defs[0]!.symbolNorm.includes('\u0000')).toBe(false);
      expect(Buffer.byteLength(hugeLookup.defs[0]!.symbolNorm, 'utf8')).toBeLessThanOrEqual(2000);

      // 3. Brand-new oversized file crashes mid-push and is deleted before retry -> `__pending__` forces full orphan purge
      process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER = '2';
      await expect(
        store.pushFileBundles(
          'org/oversized',
          [{ path: 'ephemeral_gen.go', fingerprint: 'fp-eph', defs: nextDefs, refs: nextRefs }],
          [],
          { defKeys: new Map(), refKeys: new Map() }
        )
      ).rejects.toThrow(/SPANNERCG_TEST_REGISTRY_FAIL_AFTER tripped after 2 requests/);
      delete process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;

      expect((await store.getRegistryFiles('org/oversized')).get('ephemeral_gen.go')).toBe(
        PENDING_RECEIPT_FINGERPRINT
      );
      const existingOrphan = await store.getExistingSymbolKeys('org/oversized', [
        'ephemeral_gen.go',
      ]);
      await store.pushFileBundles('org/oversized', [], ['ephemeral_gen.go'], existingOrphan);
      expect((await store.getRegistryFiles('org/oversized')).has('ephemeral_gen.go')).toBe(false);
      expect(await store.countRepoData('org/oversized')).toEqual({
        files: 1,
        defs: 14,
        refs: 10,
        jobs: 0,
      });

      // 4. `beforeRequest` self-fence abort propagates caller's EXACT error reference & class untouched!
      class CustomFenceAbortError extends Error {
        readonly fenceEpoch = 42;
      }
      const exactFenceErr = new CustomFenceAbortError('self-fence: taken over');
      let caughtFenceErr: unknown;
      try {
        await store.pushFileBundles(
          'org/oversized',
          [{ path: 'fenced.go', fingerprint: 'fp-fenced', defs: [], refs: [] }],
          [],
          { defKeys: new Map(), refKeys: new Map() },
          async () => {
            throw exactFenceErr;
          }
        );
      } catch (err) {
        caughtFenceErr = err;
      }
      expect(caughtFenceErr).toBe(exactFenceErr);
      expect(caughtFenceErr).toBeInstanceOf(CustomFenceAbortError);
      expect(caughtFenceErr).not.toBeInstanceOf(SpannerBackendError);
      expect((await store.getRegistryFiles('org/oversized')).has('fenced.go')).toBe(false);

      // 4b. Oversized (>2,000-byte) indexed file_path PK rejects loudly instead of silently truncating keys
      const overlongPath = `pkg/${'nested_dir_'.repeat(200)}file.go`;
      await expect(
        store.pushFileBundles(
          'org/oversized',
          [{ path: overlongPath, fingerprint: 'fp-long', defs: [], refs: [] }],
          [],
          { defKeys: new Map(), refKeys: new Map() }
        )
      ).rejects.toThrow(/exceeds 2000-byte B-tree key limit/);

      // 5. Concurrent multi-repo + intra-batch duplicate-PK idempotent batch writes
      delete process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS;
      const dupDef = {
        symbolHash: mkHash(500),
        symbolNorm: 'ts:conc:fn',
        symbolFull: 'scip-ts npm conc 1 f/fn().',
        nodeId: 'function:55555555555555555555555555555555',
        kind: 'function',
      };
      await Promise.all([
        store.pushFileBundles(
          'org/concurrent-a',
          [{ path: 'x.ts', fingerprint: 'fp-x', defs: [dupDef, dupDef], refs: [] }],
          [],
          { defKeys: new Map(), refKeys: new Map() }
        ),
        store.pushFileBundles(
          'org/concurrent-b',
          [{ path: 'y.ts', fingerprint: 'fp-y', defs: [dupDef], refs: [] }],
          [],
          { defKeys: new Map(), refKeys: new Map() }
        ),
      ]);
      const concLookup = await store.lookupSymbol(mkHash(500));
      expect(concLookup.defs.map((d) => d.repoId)).toEqual([
        'org/concurrent-a',
        'org/concurrent-b',
      ]);
    } finally {
      delete process.env.SPANNERCG_REGISTRY_MAX_GROUP_MODS;
      delete process.env.SPANNERCG_TEST_REGISTRY_FAIL_AFTER;
      await store.dropDatabase().catch(() => undefined);
      await store.close().catch(() => undefined);
    }
  }, 120_000);
});

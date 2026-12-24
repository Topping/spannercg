/**
 * PostgreSQL Parity Port of `__tests__/scip-sync-omni.test.ts`
 * (`__tests__/scip-sync-pg.test.ts`).
 *
 * Verifies the full SCIP writer & incremental sync loop against a LIVE
 * PostgreSQL 18+ server under the non-superuser `pgEnv.appUrl` role with
 * `egress-guard.cjs` enforced in-process and across child CLI runs:
 *   1. Exact 1:1 port of `scip-sync-omni.test.ts`: `index --scip` -> push ->
 *      line-shift mutation -> `sync --scip` -> incremental push -> remote
 *      reader sees exactly one fresh `provenance === 'scip'` edge at the
 *      shifted call site (zero stale twin).
 *   2. Cross-file SCIP type, `implements`, and overload-disambiguated call /
 *      reference edges (`StripeGateway#charge` vs `MockGateway#charge`) across
 *      CLI `index --scip` and incremental `sync --scip`, matching a fresh
 *      from-scratch SQLite SCIP index 100% (`dumpGraphForVerification` +
 *      `sampledRowOracle`).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CodeGraph } from '../src/index';
import { toPgRegistrySchema } from '../src/backends/postgres/pg-ident';
import { closeAllPostgresPools } from '../src/backends/postgres/pg-pool';
import type { QueryBuilder } from '../src/db/queries';
import { pushGraphToSpanner } from '../src/db/spanner-push';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import { RegistryStore } from '../src/registry/registry-store';
import {
  createRowOracleQueryFn,
  createScopedPgPool,
  describePg,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';
import { sampledRowOracle } from './helpers/row-sample-oracle';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const CLI_BIN = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const PACKAGE_VERSION = (require('../package.json') as { version: string }).version;

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

// ---- minimal SCIP proto3 writer (mirrors scip-sync-omni.test.ts) ------------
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
function occ(line: number, symbol: string, roles = 0, colStart = 0, colEnd = 5): number[] {
  return lenDelim(2, [
    ...lenDelim(8, [...vint(1, line), ...vint(2, colStart), ...vint(3, colEnd)]),
    ...str(2, symbol),
    ...(roles ? vint(3, roles) : []),
  ]);
}
function doc(rel: string, parts: number[][]): number[] {
  return lenDelim(2, [...str(1, rel), ...parts.flat()]);
}
function symImplRel(symbol: string, implementedSymbols: string[]): number[] {
  const rels = implementedSymbols.map((targetSym) =>
    lenDelim(4, [...str(1, targetSym), ...vint(3, 1)])
  );
  return lenDelim(3, [...str(1, symbol), ...rels.flat()]);
}

const SYM = {
  greet: 'scip-x npm t 1 `a.ts`/greet().',
  hello: 'scip-x npm t 1 `b.ts`/hello().',
};

let pgEnv!: PgTestEnvironment;
const createdGraphSchemas = new Set<string>();
const createdRegistrySlugs = new Set<string>();

function pgGraphConfig(database: string): SpannerStoreOptions {
  createdGraphSchemas.add(database);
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
});

afterAll(async () => {
  if (!pgEnv) return;
  for (const schema of createdGraphSchemas) {
    const st = SpannerStore.open({
      backend: 'postgres',
      instance: 'postgres',
      database: schema,
      postgresUrl: pgEnv.appUrl,
    });
    await st.dropDatabase().catch(() => undefined);
    await st.close().catch(() => undefined);
  }
  for (const regSlug of createdRegistrySlugs) {
    const reg = RegistryStore.open({
      backend: 'postgres',
      instance: 'postgres',
      database: regSlug,
      postgresUrl: pgEnv.appUrl,
    });
    await reg.dropDatabase().catch(() => undefined);
    await reg.close().catch(() => undefined);
  }
  await closeAllPostgresPools();
  await pgEnv.stop();
});

describePg('sync --scip against live PostgreSQL (integration)', () => {
  const runSuffix = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;

  it('writer loop: index+push, mutate, sync+push — reader sees exactly one fresh scip edge', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-scip-pg-it-'));
    const dbName = `cg-pg-scipsync-${runSuffix}`;
    const cfg = pgGraphConfig(dbName);

    const writeScip = (helloLine: number, callLine: number) => {
      const buf = Buffer.from([
        ...doc('a.ts', [occ(0, SYM.greet, 1)]),
        ...doc('b.ts', [occ(helloLine, SYM.hello, 1), occ(callLine, SYM.greet)]),
      ]);
      fs.writeFileSync(path.join(dir, 'index.scip'), buf);
      return path.join(dir, 'index.scip');
    };

    fs.writeFileSync(
      path.join(dir, 'a.ts'),
      "export function greet(): string {\n  return 'hi';\n}\n"
    );
    fs.writeFileSync(
      path.join(dir, 'b.ts'),
      "import { greet } from './a';\nexport function hello(): string {\n  return greet();\n}\n"
    );
    const cg = await CodeGraph.init(dir, { index: false });
    let store: SpannerStore | null = null;
    try {
      await cg.indexAll({ scipIndexPath: writeScip(1, 2) });
      const queries = (cg as unknown as { queries: QueryBuilder }).queries;
      const raw = (queries as unknown as { db: Parameters<typeof pushGraphToSpanner>[0]['raw'] })
        .db;

      store = await SpannerStore.create(cfg);
      await pushGraphToSpanner({ raw, queries, store, projectRoot: dir });

      // Mutate: shift b.ts by one line; regenerate the SCIP corpus like CI would
      fs.writeFileSync(
        path.join(dir, 'b.ts'),
        "// v2\nimport { greet } from './a';\nexport function hello(): string {\n  return greet();\n}\n"
      );
      const later = new Date(Date.now() + 2000);
      fs.utimesSync(path.join(dir, 'b.ts'), later, later);
      const synced = await cg.sync({ scipIndexPath: writeScip(2, 3) });
      expect(synced.filesModified).toBe(1);
      await pushGraphToSpanner({ raw, queries, store, projectRoot: dir });

      // Read back as a remote PostgreSQL reader would
      const greet = (await store.getNodesByName('greet')).find((n) => n.filePath === 'a.ts');
      expect(greet).toBeTruthy();
      const incoming = (await store.getIncomingEdges(greet!.id)).filter(
        (e) => e.kind === 'calls'
      );
      expect(incoming).toHaveLength(1); // exactly one — no stale twin
      expect(incoming[0]!.provenance).toBe('scip');
      expect(incoming[0]!.line).toBe(4); // the SHIFTED call site (1-based)
      expect(await store.scipCoverageExists()).toBe(true);
    } finally {
      await store?.dropDatabase().catch(() => undefined);
      await store?.close().catch(() => undefined);
      cg.destroy();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 120_000);

  it('pushes cross-file SCIP type, implements, and overload-disambiguated reference/call edges and converges 100% on incremental CLI sync', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-scip-ovl-pg-'));
    const refDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-scip-ovl-ref-'));
    const xdgHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-scip-ovl-xdg-'));
    const egressLog = path.join(xdgHome, 'egress-violations.jsonl');

    const regSlug = `reg-scip-${runSuffix}`;
    createdRegistrySlugs.add(regSlug);
    const repoId = `acme/scipovl-${runSuffix}`;
    const graphSchema = `cg-acme-scipovl-${runSuffix}`.slice(0, 30).replace(/-+$/, '');
    createdGraphSchemas.add(graphSchema);

    let store: SpannerStore | null = null;
    const oraclePool = createScopedPgPool(pgEnv.appUrl, { max: 3 });

    const OVL_SYM = {
      chargeReqType: 'scip-typescript npm acme 1.0.0 `types.ts`/ChargeReq#',
      gatewayIface: 'scip-typescript npm acme 1.0.0 `types.ts`/Gateway#',
      baseGatewayCls: 'scip-typescript npm acme 1.0.0 `types.ts`/BaseGateway#',
      baseGatewayCharge: 'scip-typescript npm acme 1.0.0 `types.ts`/BaseGateway#charge().',
      stripeCls: 'scip-typescript npm acme 1.0.0 `impl.ts`/StripeGateway#',
      stripeCharge: 'scip-typescript npm acme 1.0.0 `impl.ts`/StripeGateway#charge().',
      mockCls: 'scip-typescript npm acme 1.0.0 `impl.ts`/MockGateway#',
      mockCharge: 'scip-typescript npm acme 1.0.0 `impl.ts`/MockGateway#charge().',
      runCheckout: 'scip-typescript npm acme 1.0.0 `caller.ts`/runCheckout().',
      batchCheckout: 'scip-typescript npm acme 1.0.0 `caller.ts`/batchCheckout().',
      extMetrics: 'scip-typescript npm metrics-sdk 2.0.0 `index.d.ts`/recordLatency().',
    };

    const TYPES_TS = [
      'export type ChargeReq = { cents: number };',
      'export interface Gateway {',
      '  charge(req: ChargeReq): string;',
      '}',
      'export class BaseGateway {',
      '  charge(req: ChargeReq): string {',
      "    return 'base';",
      '  }',
      '}',
      '',
    ].join('\n');

    const IMPL_V1 = [
      "import { BaseGateway, type ChargeReq, type Gateway } from './types';",
      'export class StripeGateway extends BaseGateway implements Gateway {',
      '  charge(req: ChargeReq): string {',
      '    extRecordLatency(req.cents);',
      '    return `stripe:${req.cents}`;',
      '  }',
      '}',
      'export class MockGateway {',
      '  charge(req: ChargeReq): string {',
      '    return `mock:${req.cents}`;',
      '  }',
      '}',
      '',
    ].join('\n');

    // Shift `impl.ts` down by 2 lines (okhttp overload regression shape)
    const IMPL_V2 = '// shifted line 1\n// shifted line 2\n' + IMPL_V1;

    const CALLER_V1 = [
      "import type { ChargeReq } from './types';",
      "import { StripeGateway } from './impl';",
      'export function runCheckout(gw: StripeGateway, req: ChargeReq): string {',
      '  return gw.charge(req);',
      '}',
      '',
    ].join('\n');

    const CALLER_V2 = [
      "import type { ChargeReq } from './types';",
      "import { StripeGateway } from './impl';",
      'export function runCheckout(gw: StripeGateway, req: ChargeReq): string {',
      '  return gw.charge(req);',
      '}',
      'export function batchCheckout(gw: StripeGateway, req: ChargeReq): string {',
      '  return gw.charge(req);',
      '}',
      '',
    ].join('\n');

    const buildScip = (targetRoot: string, v: 1 | 2): string => {
      const shift = v === 1 ? 0 : 2;
      const callerOccs = [
        occ(2, OVL_SYM.runCheckout, 1, 16, 27),
        occ(2, OVL_SYM.stripeCls, 0, 32, 45),
        occ(2, OVL_SYM.chargeReqType, 0, 52, 61),
        occ(3, OVL_SYM.stripeCharge, 0, 12, 18),
      ];
      if (v === 2) {
        callerOccs.push(
          occ(5, OVL_SYM.batchCheckout, 1, 16, 29),
          occ(5, OVL_SYM.stripeCls, 0, 34, 47),
          occ(5, OVL_SYM.chargeReqType, 0, 54, 63),
          occ(6, OVL_SYM.stripeCharge, 0, 12, 18)
        );
      }
      const buf = Buffer.from([
        ...doc('types.ts', [
          occ(0, OVL_SYM.chargeReqType, 1, 12, 21),
          occ(1, OVL_SYM.gatewayIface, 1, 17, 24),
          occ(2, OVL_SYM.chargeReqType, 0, 14, 23),
          occ(4, OVL_SYM.baseGatewayCls, 1, 13, 24),
          occ(5, OVL_SYM.baseGatewayCharge, 1, 2, 8),
          occ(5, OVL_SYM.chargeReqType, 0, 14, 23),
        ]),
        ...doc('impl.ts', [
          occ(1 + shift, OVL_SYM.stripeCls, 1, 13, 26),
          occ(1 + shift, OVL_SYM.baseGatewayCls, 0, 35, 46),
          occ(1 + shift, OVL_SYM.gatewayIface, 0, 58, 65),
          occ(2 + shift, OVL_SYM.stripeCharge, 1, 2, 8),
          occ(2 + shift, OVL_SYM.chargeReqType, 0, 14, 23),
          occ(3 + shift, OVL_SYM.extMetrics, 0, 4, 20),
          occ(7 + shift, OVL_SYM.mockCls, 1, 13, 24),
          occ(8 + shift, OVL_SYM.mockCharge, 1, 2, 8),
          occ(8 + shift, OVL_SYM.chargeReqType, 0, 14, 23),
          symImplRel(OVL_SYM.stripeCls, [OVL_SYM.baseGatewayCls, OVL_SYM.gatewayIface]),
          symImplRel(OVL_SYM.stripeCharge, [OVL_SYM.baseGatewayCharge]),
        ]),
        ...doc('caller.ts', callerOccs),
      ]);
      const p = path.join(targetRoot, 'index.scip');
      fs.writeFileSync(p, buf);
      return p;
    };

    const cliEnv = (): NodeJS.ProcessEnv => {
      const env: NodeJS.ProcessEnv = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (
          k.startsWith('SPANNERCG_SPANNER_') ||
          k.startsWith('SPANNERCG_REGISTRY_') ||
          k === 'SPANNERCG_BACKEND' ||
          k === 'SPANNERCG_POSTGRES_URL'
        ) {
          continue;
        }
        env[k] = v;
      }
      const existingNodeOpts = env.NODE_OPTIONS ? `${env.NODE_OPTIONS} ` : '';
      return {
        ...env,
        XDG_CONFIG_HOME: xdgHome,
        APPDATA: xdgHome,
        GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-no-adc.json',
        SPANNERCG_TELEMETRY: '0',
        SPANNERCG_NO_DAEMON: '1',
        SPANNERCG_NO_WATCHDOG: '1',
        SPANNERCG_WASM_RELAUNCHED: '1',
        SPANNERCG_SPANNER_BACKEND: 'postgres',
        SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
        SPANNERCG_REGISTRY_DATABASE: regSlug,
        ...(isLoopback(pgEnv.host)
          ? {
              NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
              SPANNERCG_EGRESS_LOG: egressLog,
            }
          : {}),
      };
    };

    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: 'pipe' }).trim();

    try {
      fs.writeFileSync(
        path.join(dir, 'spannercg.json'),
        JSON.stringify({ repoId, exclude: ['index.scip'] }, null, 2) + '\n'
      );
      fs.writeFileSync(path.join(dir, 'types.ts'), TYPES_TS);
      fs.writeFileSync(path.join(dir, 'impl.ts'), IMPL_V1);
      fs.writeFileSync(path.join(dir, 'caller.ts'), CALLER_V1);
      const scip1 = buildScip(dir, 1);

      git('init', '-q');
      git('add', '-A');
      git('-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'v1 scip');

      execFileSync(process.execPath, [CLI_BIN, 'index', dir, '--scip', scip1], {
        cwd: dir,
        env: cliEnv(),
        stdio: 'pipe',
        timeout: 90_000,
      });

      // Mutate impl.ts (+2 line shift across overloaded `charge` methods) & caller.ts (+batchCheckout)
      fs.writeFileSync(path.join(dir, 'impl.ts'), IMPL_V2);
      fs.writeFileSync(path.join(dir, 'caller.ts'), CALLER_V2);
      const later = new Date(Date.now() + 2000);
      fs.utimesSync(path.join(dir, 'impl.ts'), later, later);
      fs.utimesSync(path.join(dir, 'caller.ts'), later, later);
      const scip2 = buildScip(dir, 2);
      git('add', '-A');
      git('-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'v2 scip');

      execFileSync(process.execPath, [CLI_BIN, 'sync', dir, '--scip', scip2], {
        cwd: dir,
        env: cliEnv(),
        stdio: 'pipe',
        timeout: 90_000,
      });

      store = SpannerStore.open(pgGraphConfig(graphSchema));
      expect(await store.scipCoverageExists()).toBe(true);

      // Verify overload precision: both `runCheckout` and `batchCheckout` bind strictly
      // to `StripeGateway.charge` (`provenance === 'scip'`), NEVER `MockGateway.charge`!
      const chargeNodes = (await store.getNodesByName('charge')).filter(
        (n) => n.filePath === 'impl.ts' && n.kind === 'method'
      );
      expect(chargeNodes).toHaveLength(2);
      const stripeChargeNode = chargeNodes.find((n) => n.qualifiedName.includes('StripeGateway'))!;
      const mockChargeNode = chargeNodes.find((n) => n.qualifiedName.includes('MockGateway'))!;
      expect(stripeChargeNode).toBeDefined();
      expect(mockChargeNode).toBeDefined();

      const allStripeCalls = (await store.getIncomingEdges(stripeChargeNode.id)).filter(
        (e) => e.kind === 'calls'
      );
      const stripeCalls = allStripeCalls.filter((e) => e.provenance === 'scip');
      expect(stripeCalls).toHaveLength(2);
      expect(stripeCalls.map((e) => e.line).sort((a, b) => (a ?? 0) - (b ?? 0))).toEqual([4, 7]);

      const mockCalls = (await store.getIncomingEdges(mockChargeNode.id)).filter(
        (e) => e.kind === 'calls'
      );
      expect(mockCalls).toHaveLength(0);

      // Cross-file SCIP `implements` (`StripeGateway -> Gateway`), `extends`
      // (`StripeGateway -> BaseGateway`), `overrides` (`StripeGateway.charge -> BaseGateway.charge`),
      // and type `references` (`ChargeReq`)
      const gatewayIface = (await store.getNodesByName('Gateway')).find(
        (n) => n.filePath === 'types.ts'
      )!;
      const implEdges = (await store.getIncomingEdges(gatewayIface.id)).filter(
        (e) => e.kind === 'implements'
      );
      expect(implEdges).toHaveLength(1);
      expect(implEdges[0]!.provenance).toBe('scip');

      const baseGatewayNode = (await store.getNodesByName('BaseGateway')).find(
        (n) => n.filePath === 'types.ts'
      )!;
      const extEdges = (await store.getIncomingEdges(baseGatewayNode.id)).filter(
        (e) => e.kind === 'extends'
      );
      expect(extEdges).toHaveLength(1);
      expect(extEdges[0]!.provenance).toBe('scip');

      const overrideEdges = (await store.getOutgoingEdges(stripeChargeNode.id)).filter(
        (e) => e.kind === 'overrides'
      );
      expect(overrideEdges).toHaveLength(1);
      expect(overrideEdges[0]!.provenance).toBe('scip');

      const chargeReqNode = (await store.getNodesByName('ChargeReq')).find(
        (n) => n.filePath === 'types.ts'
      )!;
      const typeRefEdges = (await store.getIncomingEdges(chargeReqNode.id)).filter(
        (e) => e.kind === 'references'
      );
      expect(typeRefEdges.length).toBeGreaterThanOrEqual(2);
      expect(typeRefEdges.every((e) => e.provenance === 'scip')).toBe(true);

      // Golden-oracle equivalence against a fresh from-scratch SQLite SCIP index
      fs.writeFileSync(path.join(refDir, 'types.ts'), TYPES_TS);
      fs.writeFileSync(path.join(refDir, 'impl.ts'), IMPL_V2);
      fs.writeFileSync(path.join(refDir, 'caller.ts'), CALLER_V2);
      const refScip = buildScip(refDir, 2);
      const refCg = await CodeGraph.init(refDir, { index: false });
      try {
        await refCg.indexAll({ scipIndexPath: refScip });
        const qRef = (refCg as unknown as { queries: QueryBuilder }).queries;
        const rawRef = (
          qRef as unknown as { db: { prepare(sql: string): { all(): unknown[] } } }
        ).db;
        const freshNodes = (
          rawRef
            .prepare(
              'SELECT kind, name, file_path, start_line, end_line FROM nodes ORDER BY file_path, start_line, kind, name'
            )
            .all() as Array<Record<string, unknown>>
        ).map((r) => JSON.stringify(r));
        const freshEdges = (
          rawRef
            .prepare(
              "SELECT s.file_path || ':' || s.name AS src, t.file_path || ':' || t.name AS tgt, e.kind AS kind, e.line AS line, COALESCE(e.provenance,'') AS prov FROM edges e JOIN nodes s ON s.id=e.source JOIN nodes t ON t.id=e.target ORDER BY src, tgt, kind, line, prov"
            )
            .all() as Array<Record<string, unknown>>
        ).map((r) => JSON.stringify(r));

        const pgDump = await store.dumpGraphForVerification();
        expect(pgDump.nodes).toEqual(freshNodes);
        expect(pgDump.edges).toEqual(freshEdges);
      } finally {
        refCg.destroy();
      }

      // Row-level oracle across graph + registry (`symbol_defs` + `symbol_refs`)
      await sampledRowOracle({
        localDbPath: path.join(dir, '.spannercg', 'spannercg.db'),
        gq: createRowOracleQueryFn(oraclePool, graphSchema),
        rq: createRowOracleQueryFn(oraclePool, toPgRegistrySchema(regSlug)),
        repoId,
        extractorVersion: PACKAGE_VERSION,
        n: 200,
        seed: 20260204,
      });

      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      await store?.close().catch(() => undefined);
      await oraclePool.end().catch(() => undefined);
      for (const d of [dir, refDir, xdgHome]) {
        fs.rmSync(d, { recursive: true, force: true });
      }
    }
  }, 180_000);
});

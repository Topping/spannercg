/**
 * PostgreSQL Parity Port of `__tests__/stateless-writer-omni.test.ts`
 * (`__tests__/stateless-writer-pg.test.ts`).
 *
 * Verifies stateless writer (`--no-local-state` & CI env-pinned auto-stateless)
 * against a LIVE PostgreSQL 18+ server under the non-superuser `pgEnv.appUrl`
 * role with `egress-guard.cjs` enforced in-process and in every child CLI run:
 *   1. Derivation-aware push fingerprints: no-op when unchanged; artifact-only
 *      SCIP refresh re-pushes exclusively the covered file whose document changed.
 *   2. `index --no-local-state`: indexes in disposable `$TMPDIR` scratch, pushes
 *      to PostgreSQL, and leaves zero `.spannercg` or coordinate files in repo.
 *   3. Level-2 stateless incremental `sync` (auto-engaged without `--no-local-state`
 *      when `SPANNERCG_SPANNER_*` env pins target DB with no `.spannercg`):
 *      hydrate -> sync -> push === full from-scratch index (golden oracle),
 *      exercising cross-file edge reattach, `#1240` failed-ref retry resolution,
 *      and deleted-file cleanup.
 *   4. Supertype touch implementer-family hydration (`getImplementsEdgesByTargetNames`
 *      + `streamNodesByIds` + `getMethodsOfClasses` under `SPANNERCG_HYDRATE_CHUNK=1`)
 *      matching a full from-scratch index 100%.
 *   5. Registry-resolved `--no-local-state` multi-commit incremental edits/adds/deletes
 *      via committed `{ repoId }` without `SPANNERCG_SPANNER_DATABASE` pin.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CodeGraph } from '../src/index';
import { closeAllPostgresPools } from '../src/backends/postgres/pg-pool';
import type { QueryBuilder } from '../src/db/queries';
import { pushGraphToSpanner } from '../src/db/spanner-push';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import { RegistryStore } from '../src/registry/registry-store';
import { describePg, requirePg, type PgTestEnvironment } from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const CLI_BIN = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

// ---- minimal SCIP proto3 writer (mirrors stateless-writer-omni.test.ts) -----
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
function doc(rel: string, parts: number[][]): number[] {
  return lenDelim(2, [...str(1, rel), ...parts.flat()]);
}

const SYM = {
  greet: 'scip-x npm t 1 `a.ts`/greet().',
  hello: 'scip-x npm t 1 `b.ts`/hello().',
};
const A_TS = "export function greet(): string {\n  return 'hi';\n}\n";
const B_TS =
  "import { greet } from './a';\nexport function hello(): string {\n  return greet();\n}\n";

let pgEnv!: PgTestEnvironment;
let xdgHome = '';
let egressLog = '';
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

function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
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
    SPANNERCG_SKIP_SPANNER_PREFLIGHT: '1',
    ...(isLoopback(pgEnv.host)
      ? {
          NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
          SPANNERCG_EGRESS_LOG: egressLog,
        }
      : {}),
    ...extra,
  };
}

function dumpFreshSqliteOracle(sourceDir: string): Promise<{ nodes: string[]; edges: string[] }> {
  return (async () => {
    const ref = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-sw-pg-ref-'));
    try {
      for (const f of fs.readdirSync(sourceDir)) {
        if (f.endsWith('.ts')) {
          fs.copyFileSync(path.join(sourceDir, f), path.join(ref, f));
        }
      }
      const cgRef = await CodeGraph.init(ref, { index: false });
      try {
        await cgRef.indexAll({});
        const qRef = (cgRef as unknown as { queries: QueryBuilder }).queries;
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
        return { nodes: freshNodes, edges: freshEdges };
      } finally {
        cgRef.destroy();
      }
    } finally {
      fs.rmSync(ref, { recursive: true, force: true });
    }
  })();
}

beforeAll(async () => {
  pgEnv = await requirePg();
  await initGrammars();
  await loadAllGrammars();
  xdgHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-sw-pg-xdg-'));
  egressLog = path.join(xdgHome, 'egress-violations.jsonl');
});

afterAll(async () => {
  if (xdgHome) fs.rmSync(xdgHome, { recursive: true, force: true });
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

describePg('stateless writer against live PostgreSQL (integration)', () => {
  const runSuffix = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;

  it('push fingerprints: no-op when unchanged; artifact-only refresh re-pushes exactly the covered file', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-fp-pg-'));
    const dbName = `cg-pg-fingerp-${runSuffix}`;
    const cfg = pgGraphConfig(dbName);

    const writeScip = (withExtraARef: boolean) => {
      const aParts = [occ(0, SYM.greet, 1), ...(withExtraARef ? [occ(2, SYM.greet)] : [])];
      const buf = Buffer.from([
        ...doc('a.ts', aParts),
        ...doc('b.ts', [occ(1, SYM.hello, 1), occ(2, SYM.greet)]),
      ]);
      fs.writeFileSync(path.join(dir, 'index.scip'), buf);
      return path.join(dir, 'index.scip');
    };

    fs.writeFileSync(path.join(dir, 'a.ts'), A_TS);
    fs.writeFileSync(path.join(dir, 'b.ts'), B_TS);
    const cg = await CodeGraph.init(dir, { index: false });
    let store: SpannerStore | null = null;
    try {
      await cg.indexAll({ scipIndexPath: writeScip(false) });
      const queries = (cg as unknown as { queries: QueryBuilder }).queries;
      const raw = (queries as unknown as { db: Parameters<typeof pushGraphToSpanner>[0]['raw'] })
        .db;
      store = await SpannerStore.create(cfg);

      const first = await pushGraphToSpanner({ raw, queries, store, projectRoot: dir });
      expect(first.filesPushed).toBe(2);

      // Same repo, same artifact: composite fingerprints agree remote/local.
      const second = await pushGraphToSpanner({ raw, queries, store, projectRoot: dir });
      expect(second.filesPushed).toBe(0);
      expect(second.unchanged).toBe(2);

      // ARTIFACT-ONLY refresh: a.ts's SCIP document gains an occurrence while
      // source bytes stay byte-identical. Only a.ts re-transfers.
      const synced = await cg.sync({ scipIndexPath: writeScip(true) });
      expect(synced.filesChecked).toBeGreaterThanOrEqual(0);
      const third = await pushGraphToSpanner({ raw, queries, store, projectRoot: dir });
      expect(third.filesPushed).toBe(1);
      expect(third.unchanged).toBe(1);
    } finally {
      await store?.dropDatabase().catch(() => undefined);
      await store?.close().catch(() => undefined);
      cg.destroy();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 120_000);

  it('index --no-local-state: pushes to PostgreSQL and leaves zero local state', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-eph-pg-'));
    const dbName = `cg-pg-ephemer-${runSuffix}`;
    let store: SpannerStore | null = null;
    try {
      fs.writeFileSync(path.join(dir, 'a.ts'), A_TS);
      fs.writeFileSync(path.join(dir, 'b.ts'), B_TS);

      execFileSync(process.execPath, [CLI_BIN, 'index', dir, '--no-local-state', '--quiet'], {
        env: childEnv({
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_SPANNER_DATABASE: dbName,
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
        }),
        stdio: 'pipe',
        timeout: 90_000,
      });

      // Zero local state: no .spannercg* workspace survives AND no spannercg.json created
      expect(fs.readdirSync(dir).sort()).toEqual(['a.ts', 'b.ts']);

      store = SpannerStore.open(pgGraphConfig(dbName));
      const greet = (await store.getNodesByName('greet')).find((n) => n.filePath === 'a.ts');
      expect(greet).toBeTruthy();
      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      await store?.dropDatabase().catch(() => undefined);
      await store?.close().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 120_000);
});

describePg('level 2: stateless incremental sync against live PostgreSQL (integration)', () => {
  const runSuffix = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;

  it('hydrate -> sync -> push === full index (golden oracle), with reattach + retry + removal', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-l2-pg-'));
    const dbName = `cg-pg-lvltwo-${runSuffix}`;
    let store: SpannerStore | null = null;
    try {
      // Seed state: b.ts calls greet (cross-file edge INTO a.ts) and futureFn
      // (unresolvable -> parked failed retry row). c.ts exists to be deleted.
      // b.ts is NEVER touched again.
      fs.writeFileSync(path.join(dir, 'a.ts'), A_TS);
      fs.writeFileSync(
        path.join(dir, 'b.ts'),
        "import { greet } from './a';\nexport function hello(): string {\n  futureFn();\n  return greet();\n}\n"
      );
      fs.writeFileSync(path.join(dir, 'c.ts'), 'export function gone(): number { return 1; }\n');

      const seed = await CodeGraph.init(dir, { index: false });
      await seed.indexAll({});
      const q0 = (seed as unknown as { queries: QueryBuilder }).queries;
      const raw0 = (q0 as unknown as { db: Parameters<typeof pushGraphToSpanner>[0]['raw'] }).db;
      store = await SpannerStore.create(pgGraphConfig(dbName));
      await pushGraphToSpanner({ raw: raw0, queries: q0, store, projectRoot: dir });
      seed.destroy();

      // Stateless CI runner premise: NO local `.spannercg` survives
      fs.rmSync(path.join(dir, '.spannercg'), { recursive: true, force: true });

      // Commits: a.ts shifts (b.ts edge must reattach), d.ts defines futureFn
      // (b.ts parked retry ref must resolve), c.ts is removed.
      fs.writeFileSync(path.join(dir, 'a.ts'), '// v2\n' + A_TS);
      fs.writeFileSync(path.join(dir, 'd.ts'), 'export function futureFn(): void { }\n');
      fs.rmSync(path.join(dir, 'c.ts'));

      // Deliberately omit `--no-local-state`: CI env pin + absent `.spannercg`
      // must engage stateless hydration automatically!
      execFileSync(process.execPath, [CLI_BIN, 'sync', dir, '--quiet'], {
        env: childEnv({
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_SPANNER_DATABASE: dbName,
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
          SPANNERCG_HYDRATE_CHUNK: '1',
          SPANNERCG_HYDRATE_READ_CONCURRENCY: '2',
        }),
        stdio: 'pipe',
        timeout: 90_000,
      });

      expect(fs.readdirSync(dir).sort()).toEqual(['a.ts', 'b.ts', 'd.ts']);

      const fresh = await dumpFreshSqliteOracle(dir);
      const remote = await store.dumpGraphForVerification();
      expect(remote.nodes).toEqual(fresh.nodes);
      expect(remote.edges).toEqual(fresh.edges);
      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      await store?.dropDatabase().catch(() => undefined);
      await store?.close().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 180_000);

  it('supertype touch pulls the implementer family (golden oracle)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-l2fam-pg-'));
    const dbName = `cg-pg-lvlfam-${runSuffix}`;
    let store: SpannerStore | null = null;
    try {
      fs.writeFileSync(
        path.join(dir, 'iface.ts'),
        'export interface Handler { handle(x: number): number; }\nexport function base(x: number): number { return x + 1; }\n'
      );
      fs.writeFileSync(
        path.join(dir, 'impl1.ts'),
        "import type { Handler } from './iface';\nimport { base } from './iface';\nexport class SvcOne implements Handler {\n  handle(x: number): number { return base(x) + 1; }\n}\n"
      );
      fs.writeFileSync(
        path.join(dir, 'impl2.ts'),
        "import type { Handler } from './iface';\nimport { base } from './iface';\nexport class SvcTwo implements Handler {\n  handle(x: number): number { return base(x) + 2; }\n}\n"
      );

      const seed = await CodeGraph.init(dir, { index: false });
      await seed.indexAll({});
      const q0 = (seed as unknown as { queries: QueryBuilder }).queries;
      const raw0 = (q0 as unknown as { db: Parameters<typeof pushGraphToSpanner>[0]['raw'] }).db;
      store = await SpannerStore.create(pgGraphConfig(dbName));
      await pushGraphToSpanner({ raw: raw0, queries: q0, store, projectRoot: dir });
      seed.destroy();

      fs.rmSync(path.join(dir, '.spannercg'), { recursive: true, force: true });

      // Touch ONLY the supertype's file — implementers stay untouched on disk
      fs.writeFileSync(
        path.join(dir, 'iface.ts'),
        '// v2\nexport interface Handler { handle(x: number): number; }\nexport function base(x: number): number { return x + 1; }\n'
      );

      execFileSync(process.execPath, [CLI_BIN, 'sync', dir, '--quiet'], {
        env: childEnv({
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_SPANNER_DATABASE: dbName,
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
          SPANNERCG_HYDRATE_CHUNK: '1',
        }),
        stdio: 'pipe',
        timeout: 90_000,
      });
      expect(fs.readdirSync(dir).filter((n) => n.startsWith('.spannercg'))).toEqual([]);

      const fresh = await dumpFreshSqliteOracle(dir);
      const remote = await store.dumpGraphForVerification();
      expect(remote.nodes).toEqual(fresh.nodes);
      expect(remote.edges).toEqual(fresh.edges);
      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      await store?.dropDatabase().catch(() => undefined);
      await store?.close().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 180_000);

  it('registry-resolved --no-local-state: multi-step edits, adds, and deletes without persisted .spannercg match full index', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-l2reg-pg-'));
    const regSlug = `reg-sw-${runSuffix}`;
    createdRegistrySlugs.add(regSlug);
    const repoId = `acme/swreg-${runSuffix}`;
    const graphDb = `cg-acme-swreg-${runSuffix}`.slice(0, 30).replace(/-+$/, '');
    createdGraphSchemas.add(graphDb);

    let store: SpannerStore | null = null;
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: 'pipe' }).trim();

    try {
      fs.writeFileSync(
        path.join(dir, 'spannercg.json'),
        JSON.stringify({ repoId }, null, 2) + '\n'
      );
      fs.writeFileSync(path.join(dir, 'a.ts'), A_TS);
      fs.writeFileSync(
        path.join(dir, 'b.ts'),
        "import { greet } from './a';\nexport function hello(): string {\n  laterStep();\n  return greet();\n}\n"
      );
      fs.writeFileSync(path.join(dir, 'obsolete.ts'), 'export function oldApi(): void {}\n');
      git('init', '-q');
      git('add', '-A');
      git('-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'initial');

      const regEnv = childEnv({
        SPANNERCG_SPANNER_BACKEND: 'postgres',
        SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
        SPANNERCG_REGISTRY_DATABASE: regSlug,
      });

      // Step 1: `index --no-local-state` resolved through registry
      execFileSync(process.execPath, [CLI_BIN, 'index', dir, '--no-local-state', '--quiet'], {
        env: regEnv,
        stdio: 'pipe',
        timeout: 90_000,
      });
      expect(fs.existsSync(path.join(dir, '.spannercg'))).toBe(false);

      // Step 2: Edit a.ts, add step.ts, delete obsolete.ts -> `sync --no-local-state`
      fs.writeFileSync(
        path.join(dir, 'a.ts'),
        "export function greet(): string {\n  return 'hi-v2';\n}\nexport function helper(): number { return 7; }\n"
      );
      fs.writeFileSync(path.join(dir, 'step.ts'), 'export function laterStep(): number { return 1; }\n');
      fs.rmSync(path.join(dir, 'obsolete.ts'));
      git('add', '-A');
      git('-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'delta 2');
      const sha2 = git('rev-parse', 'HEAD');

      execFileSync(process.execPath, [CLI_BIN, 'sync', dir, '--no-local-state', '--quiet'], {
        env: regEnv,
        stdio: 'pipe',
        timeout: 90_000,
      });
      expect(fs.existsSync(path.join(dir, '.spannercg'))).toBe(false);
      // Committed spannercg.json retains strictly `{ repoId }`
      expect(JSON.parse(fs.readFileSync(path.join(dir, 'spannercg.json'), 'utf8'))).toEqual({
        repoId,
      });

      store = SpannerStore.open(pgGraphConfig(graphDb));
      const fresh = await dumpFreshSqliteOracle(dir);
      const remote = await store.dumpGraphForVerification();
      expect(remote.nodes).toEqual(fresh.nodes);
      expect(remote.edges).toEqual(fresh.edges);

      const reg = RegistryStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: regSlug,
        postgresUrl: pgEnv.appUrl,
      });
      try {
        const repoRow = await reg.getRepo(repoId);
        expect(repoRow?.head_sha).toBe(sha2);
        expect(repoRow?.writer_epoch).toBe(2);
      } finally {
        await reg.close();
      }
      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      await store?.close().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 180_000);
});

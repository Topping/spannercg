/**
 * PostgreSQL Parity Port of `__tests__/registry-chaos-omni.test.ts`
 * (`__tests__/registry-chaos-pg.test.ts` — `REQ-PAR-06`, `REQ-AWS-01..02`, `REQ-SEC-03`).
 *
 * Seeded multi-round random crash-point & mutation convergence soak against
 * live PostgreSQL (`pgEnv.appUrl`, non-superuser role, under `egress-guard.cjs`
 * in-process and across spawned CLI workers).
 *
 * Honors `SPANNERCG_CHAOS_RUNS` (and `SPANNERCG_CHAOS_SEED`) identically to
 * `__tests__/registry-chaos-omni.test.ts`:
 *   SPANNERCG_CHAOS_RUNS=15 npm run test:quiet -- __tests__/registry-chaos-pg.test.ts
 *   npm run test:pg:chaos
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { Pool } from 'pg';
import { CodeGraph } from '../src/index';
import { toPgRegistrySchema } from '../src/backends/postgres/pg-ident';
import { createDatabase } from '../src/db/sqlite-adapter';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import {
  PENDING_RECEIPT_FINGERPRINT,
  RegistryStore,
  type RegistryConfig,
} from '../src/registry/registry-store';
import {
  PG_ENABLED,
  createRowOracleQueryFn,
  createScopedPgPool,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';
import { sampledRowOracle } from './helpers/row-sample-oracle';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const RUNS = Number(process.env.SPANNERCG_CHAOS_RUNS ?? 0);
const CLI = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const EXTRACTOR_VERSION = (require('../package.json') as { version: string }).version;

// Matches JobLedger's 5_000ms env floor so post-crash sleep deterministically expires stale leases.
const TTL_MS = 5_000;
const POINTS = [
  'after-claim',
  'after-plan',
  'graph-slab:1',
  'graph-slab:2',
  'between-pushes',
  'registry-request:1',
  'before-commit',
] as const;

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

// Deterministic PRNG (mulberry32) — seed printed for exact failure replay.
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

let pgEnv!: PgTestEnvironment;
let oraclePool: Pool | null = null;
let dir = '';
let scratchHome = '';
let egressLog = '';
let graphDb = '';
let regDb = '';
const REPO = 'acme/chaos';

function pgGraphConfig(database: string): SpannerStoreOptions {
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  };
}

function pgRegistryCoords(database: string): RegistryConfig {
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  } as unknown as RegistryConfig;
}

function env(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const clean: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (
      k.startsWith('SPANNERCG_SPANNER_') ||
      k.startsWith('SPANNERCG_REGISTRY_') ||
      k.startsWith('SPANNERCG_TEST_') ||
      k === 'SPANNERCG_BACKEND' ||
      k === 'SPANNERCG_POSTGRES_URL' ||
      k === 'SPANNERCG_POSTGRES_PASSWORD_CMD'
    ) {
      continue;
    }
    clean[k] = v;
  }
  const existingNodeOpts = clean.NODE_OPTIONS ? `${clean.NODE_OPTIONS} ` : '';
  return {
    ...clean,
    XDG_CONFIG_HOME: scratchHome,
    APPDATA: scratchHome,
    GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-no-adc.json',
    SPANNERCG_TELEMETRY: '0',
    SPANNERCG_NO_UPDATE_CHECK: '1',
    SPANNERCG_NO_DAEMON: '1',
    SPANNERCG_SPANNER_BACKEND: 'postgres',
    SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
    SPANNERCG_SPANNER_DATABASE: graphDb,
    SPANNERCG_REGISTRY_DATABASE: regDb,
    SPANNERCG_REGISTRY_REPO_ID: REPO,
    SPANNERCG_JOB_TTL_MS: String(TTL_MS),
    SPANNERCG_PUSH_FILE_SLAB: '1',
    SPANNERCG_REGISTRY_GROUPS: '1',
    SPANNERCG_NO_WATCHDOG: '1',
    SPANNERCG_PPID_POLL_MS: '0',
    SPANNERCG_WASM_RELAUNCHED: '1',
    ...(isLoopback(pgEnv.host)
      ? {
          NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
          SPANNERCG_EGRESS_LOG: egressLog,
        }
      : {}),
    ...extra,
  };
}

function run(extra: Record<string, string> = {}): Promise<{ code: number | null; out: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, 'sync'], { cwd: dir, env: env(extra) });
    let out = '';
    child.stdout!.on('data', (d) => (out += d));
    child.stderr!.on('data', (d) => (out += d));
    child.on('exit', (code) => resolve({ code, out }));
  });
}

function bumpMtime(filePath: string, round: number): void {
  const future = new Date(Date.now() + (round + 1) * 1000);
  fs.utimesSync(filePath, future, future);
}

function applySeededMutation(rand: () => number, round: number): string {
  const victim = Math.floor(rand() * 4);
  const mode = Math.floor(rand() * 4);
  const victimPath = path.join(dir, `c${victim}.ts`);
  const dynPath = path.join(dir, 'c_dyn.ts');

  if (mode === 0) {
    // Comment touch (gate no-op / receipt update shape)
    fs.appendFileSync(victimPath, `// r${round}\n`);
    bumpMtime(victimPath, round);
    return `comment(c${victim}.ts)`;
  }

  if (mode === 1) {
    // Add a new exported function calling a sibling file (cross-file node + edge delta)
    const calleeIdx = (victim + 1) % 4;
    fs.appendFileSync(
      victimPath,
      `export function extra_${round}_v${victim}(): number {\n  return g${calleeIdx}() + ${round};\n}\n`
    );
    bumpMtime(victimPath, round);
    return `addFn(c${victim}.ts->g${calleeIdx})`;
  }

  if (mode === 2) {
    // Toggle dynamic file addition / removal (file lifecycle + cross-file edge restore/cleanup)
    if (fs.existsSync(dynPath)) {
      fs.rmSync(dynPath);
      return 'removeFile(c_dyn.ts)';
    }
    fs.writeFileSync(
      dynPath,
      `import { g0 } from './c0';\nexport function dynFn_${round}(): number {\n  return g0() * ${round + 2};\n}\n`
    );
    bumpMtime(dynPath, round);
    return 'addFile(c_dyn.ts)';
  }

  // Multi-file touch across two modules so multi-slab & multi-request boundaries fire
  const second = (victim + 2) % 4;
  const secondPath = path.join(dir, `c${second}.ts`);
  fs.appendFileSync(
    victimPath,
    `export const K_${round}_A = ${round};\n`
  );
  fs.appendFileSync(
    secondPath,
    `export function pair_${round}(): number {\n  return g${victim}() + ${round};\n}\n`
  );
  bumpMtime(victimPath, round);
  bumpMtime(secondPath, round);
  return `multiTouch(c${victim}.ts,c${second}.ts)`;
}

async function assertRoundConverged(round: number, seed: number): Promise<void> {
  const g = SpannerStore.open(pgGraphConfig(graphDb));
  const reg = RegistryStore.open(pgRegistryCoords(regDb));
  try {
    const counts = await g.getNodeAndEdgeCount();
    const remoteUnresolved = await g.getUnresolvedReferencesCount();
    const pgDump = await g.dumpGraphForVerification();

    let expectedFiles = 0;
    const { db: localDb } = createDatabase(path.join(dir, '.spannercg', 'spannercg.db'), {
      readOnly: true,
    });
    try {
      const localCnt = (t: string) =>
        Number((localDb.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n);
      expectedFiles = localCnt('files');
      expect(counts.nodes, `seed=${seed} round=${round}: nodes count`).toBe(localCnt('nodes'));
      expect(counts.edges, `seed=${seed} round=${round}: edges count`).toBe(localCnt('edges'));
      expect(remoteUnresolved, `seed=${seed} round=${round}: unresolved_refs count`).toBe(
        localCnt('unresolved_refs')
      );

      const localNodes = (
        localDb
          .prepare(
            'SELECT kind, name, file_path, start_line, end_line FROM nodes ORDER BY file_path, start_line, kind, name'
          )
          .all() as Array<Record<string, unknown>>
      ).map((r) => JSON.stringify(r));
      const localEdges = (
        localDb
          .prepare(
            "SELECT s.file_path || ':' || s.name AS src, t.file_path || ':' || t.name AS tgt, e.kind AS kind, e.line AS line, COALESCE(e.provenance,'') AS prov FROM edges e JOIN nodes s ON s.id=e.source JOIN nodes t ON t.id=e.target ORDER BY src, tgt, kind, line, prov"
          )
          .all() as Array<Record<string, unknown>>
      ).map((r) => JSON.stringify(r));
      expect(pgDump.nodes, `seed=${seed} round=${round}: natural-key nodes`).toEqual(localNodes);
      expect(pgDump.edges, `seed=${seed} round=${round}: natural-key edges`).toEqual(localEdges);
    } finally {
      localDb.close();
    }

    const receipts = await reg.getRegistryFiles(REPO);
    expect(receipts.size, `seed=${seed} round=${round}: receipt count`).toBe(expectedFiles);
    for (const [, fp] of receipts) {
      expect(fp, `seed=${seed} round=${round}: zero pending sentinel receipts`).not.toBe(
        PENDING_RECEIPT_FINGERPRINT
      );
    }

    const repoRow = await reg.getRepo(REPO);
    expect(repoRow, `seed=${seed} round=${round}: repo registered`).not.toBeNull();
    expect(
      repoRow!.active_job_id,
      `seed=${seed} round=${round}: no lingering active_job_id`
    ).toBeNull();

    const latestJobs = await reg.listRecentJobs(REPO, 1);
    expect(latestJobs[0]?.state, `seed=${seed} round=${round}: latest job DONE`).toBe('DONE');

    await sampledRowOracle({
      localDbPath: path.join(dir, '.spannercg', 'spannercg.db'),
      gq: createRowOracleQueryFn(oraclePool!, graphDb),
      rq: createRowOracleQueryFn(oraclePool!, toPgRegistrySchema(regDb)),
      repoId: REPO,
      extractorVersion: EXTRACTOR_VERSION,
      n: 20,
      seed: (seed + round) >>> 0,
    });

    expect(fs.existsSync(egressLog), `seed=${seed} round=${round}: zero GCP egress`).toBe(false);
  } finally {
    await g.close().catch(() => undefined);
    await reg.close().catch(() => undefined);
  }
}

describe.runIf(PG_ENABLED && RUNS > 0)(
  'chaos soak: random crash points against live PostgreSQL, always converges',
  () => {
    beforeAll(async () => {
      pgEnv = await requirePg();
      oraclePool = createScopedPgPool(pgEnv.appUrl, { max: 4 });
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-chaos-pg-'));
      scratchHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-chaos-pg-home-'));
      egressLog = path.join(scratchHome, 'egress-violations.jsonl');

      const suffix = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
      graphDb = `cg-it-chaos-${suffix}`;
      regDb = `reg-it-chaos-${suffix}`;

      // 4 interconnected TypeScript modules so cross-file edges exist across every round
      for (let i = 0; i < 4; i++) {
        const next = (i + 1) % 4;
        const imports = Array.from({ length: 4 }, (_, j) =>
          j === i ? '' : `import { g${j} } from './c${j}';\nvoid g${j};\n`
        ).join('');
        const body =
          i === 3
            ? `export function g3(): number {\n  return 3;\n}\n`
            : `${imports}export function g${i}(): number {\n  return g${next}() + ${i};\n}\n`;
        const content =
          i === 3 ? `${imports}${body}` : body;
        fs.writeFileSync(path.join(dir, `c${i}.ts`), content);
      }
      fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId: REPO }));
      const git = (...a: string[]) => execFileSync('git', a, { cwd: dir, stdio: 'pipe' });
      git('init', '-q');
      git('add', '-A');
      git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init');

      // Pre-create persistent `.spannercg/` workbench mode before running onboarding `index`.
      const boot = await CodeGraph.init(dir, { index: false });
      boot.destroy();
      execFileSync(process.execPath, [CLI, 'index'], {
        cwd: dir,
        env: env(),
        stdio: 'pipe',
        timeout: 90_000,
      });
    }, 180_000);

    afterAll(async () => {
      await oraclePool?.end().catch(() => undefined);
      oraclePool = null;
      if (dir) fs.rmSync(dir, { recursive: true, force: true });
      if (scratchHome) fs.rmSync(scratchHome, { recursive: true, force: true });
      if (!pgEnv) return;
      if (regDb) {
        const regSt = RegistryStore.open(pgRegistryCoords(regDb));
        await regSt.dropDatabase().catch(() => undefined);
        await regSt.close().catch(() => undefined);
      }
      if (graphDb) {
        const gSt = SpannerStore.open(pgGraphConfig(graphDb));
        await gSt.dropDatabase().catch(() => undefined);
        await gSt.close().catch(() => undefined);
      }
      await pgEnv.stop();
    }, 120_000);

    const SEED = Number(
      process.env.SPANNERCG_CHAOS_SEED ?? Math.floor(Math.random() * 2 ** 31)
    );

    it(
      `survives ${RUNS} seeded rounds (seed=${SEED})`,
      async () => {
        const seed = SEED;
        // eslint-disable-next-line no-console
        console.log(`chaos seed: ${seed} (replay with SPANNERCG_CHAOS_SEED=${seed})`);
        const rand = rng(seed);

        for (let round = 0; round < RUNS; round++) {
          const mutDesc = applySeededMutation(rand, round);
          const point = POINTS[Math.floor(rand() * POINTS.length)]!;
          const ctxLabel = `seed=${seed} round=${round} (${mutDesc}) point=${point}`;
          try {
            const crashed = await run({ SPANNERCG_TEST_CRASH_AT: point });
            // 43 = injected crash; 0 = point wasn't reached (e.g. graph-slab:2 on a 1-file diff)
            expect([0, 43], `${ctxLabel}:\n${crashed.out}`).toContain(crashed.code);

            if (crashed.code === 43) {
              // Let the crashed writer's claim go stale on PostgreSQL's server clock.
              await new Promise((r) => setTimeout(r, TTL_MS + 700));
            }

            const heal = await run();
            expect(heal.code, `${ctxLabel} heal:\n${heal.out}`).toBe(0);
            const again = await run();
            expect(again.code, `${ctxLabel} again:\n${again.out}`).toBe(0);
            expect(again.out, `${ctxLabel} idempotent output`).toMatch(
              /already up to date|pushed 0|unchanged\)/
            );

            await assertRoundConverged(round, seed);
          } catch (err) {
            if (err instanceof Error && !err.message.includes(`seed=${seed}`)) {
              err.message = `[replay: SPANNERCG_CHAOS_SEED=${seed} round=${round}/${RUNS} mut=${mutDesc} point=${point}] ${err.message}`;
            }
            throw err;
          }
        }
      },
      Math.max(180_000, RUNS * 60_000)
    );
  }
);

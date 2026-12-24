/**
 * PostgreSQL Parity Port of `__tests__/registry-failure-matrix-omni.test.ts`
 * (`__tests__/registry-failure-matrix-pg.test.ts` — `REQ-PAR-06`, `REQ-AWS-01..02`, `REQ-SEC-02..03`).
 *
 * Executes the full failure-domain matrix against live PostgreSQL (`pgEnv.appUrl`,
 * non-superuser role, under `egress-guard.cjs` in-process and across spawned CLI
 * workers) with real process kills (`exit 43`), `SIGSTOP`/`SIGCONT` zombie freezes,
 * and a multi-table natural-key + sampled-row convergence oracle after every scenario:
 *   - F12: PostgreSQL 90-day retention policy & index (`idx_index_jobs_repo_created`
 *          + `ON DELETE CASCADE` + opportunistic terminal-job GC in `claim()`);
 *   - F1/F14: crash right after claiming (`after-claim`) — zero residue, immediate
 *             rerun excluded, 1-TTL takeover heals;
 *   - F1b: crash right after persisting plan (`after-plan`) and before slab 1
 *          (`graph-slab:1`) — planned files persisted and healed;
 *   - F2: crash mid-graph-push (`graph-slab:2`) — partial graph slabs & cross-file
 *         edges healed via `job_planned_files`;
 *   - F3: crash between pushes (`between-pushes`) — registry receipt wall drives heal;
 *   - F4: crash mid-registry-push (`registry-request:1` & `registry-request:2`) +
 *         `PENDING_RECEIPT_FINGERPRINT` (`__pending__`) sentinel healing;
 *   - F5: crash before commit point (`before-commit`) — next run no-ops and flips `head_sha`/`DONE`;
 *   - F6: `SIGSTOP` zombie across `PUSH_GRAPH` (`graph-slab`) AND `PUSH_REGISTRY`
 *         (`registry-request`) — zombie self-fences on `SIGCONT`, successor owns the world;
 *   - F7: claim race (`SPANNERCG_TEST_HOLD_AT=after-plan`) — active lease excludes rival;
 *   - F9: repeated `FAILED` (`SPANNERCG_TEST_REGISTRY_FAIL_AFTER=0`) forensics + instant heal;
 *   - F10: registry unreachable / rejected at start — zero graph mutations, credentials redacted;
 *   - #38: out-of-band node damage — `sync` is blind by design; `drop-repo` + `index` rebuilds;
 *   - #37 / #37b / #37c: SCIP downgrade & `artifact_policy=required` guards (including
 *         `--no-local-state` fail-fast before hydration and `--no-scip-guard` one-run override);
 *   - F11: bottom-up `purgeRepo` isolates sibling repos and fast-forwards `writer_epoch` on rebuild;
 *   - #58: onboarding gate (`DONE` refuses `index`, `drop-repo` reopens, interrupted `index` resumes).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { Pool } from 'pg';
import { CodeGraph } from '../src/index';
import {
  quotePgSchema,
  renderPostgresRegistryDdl,
  toPgRegistrySchema,
} from '../src/backends/postgres/pg-ident';
import { DEFAULT_PG_JOB_RETENTION_MS } from '../src/backends/postgres/postgres-job-ledger';
import { createDatabase } from '../src/db/sqlite-adapter';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import {
  PENDING_RECEIPT_FINGERPRINT,
  RegistryStore,
  type RegistryConfig,
} from '../src/registry/registry-store';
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

const CLI = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const EXTRACTOR_VERSION = (require('../package.json') as { version: string }).version;

// Matches JobLedger's 5_000ms env floor so `sleep(TTL_MS + 800)` deterministically
// exceeds server-side `clock_timestamp() - heartbeat_at` with zero timing races.
const TTL_MS = 5_000;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

let pgEnv!: PgTestEnvironment;
let oraclePool: Pool | null = null;
let dir = '';
let scratchHome = '';
let egressLog = '';
let graphDb = '';
let regDb = '';
const REPO = 'acme/matrix';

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

function baseEnv(extra: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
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
  const merged: NodeJS.ProcessEnv = {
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
    SPANNERCG_PUSH_FILE_SLAB: '1', // multi-slab pushes on a 3-file repo
    SPANNERCG_REGISTRY_GROUPS: '1', // 1 file group per registry transaction
    SPANNERCG_NO_WATCHDOG: '1',
    SPANNERCG_PPID_POLL_MS: '0',
    SPANNERCG_WASM_RELAUNCHED: '1', // spawned PID IS the worker for SIGSTOP/SIGCONT
    ...(isLoopback(pgEnv.host)
      ? {
          NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
          SPANNERCG_EGRESS_LOG: egressLog,
        }
      : {}),
  };
  for (const [k, v] of Object.entries(extra)) {
    if (v === undefined) delete merged[k];
    else merged[k] = v;
  }
  return merged;
}

interface RunResult {
  code: number | null;
  out: string;
}

function runCli(
  env: Record<string, string | undefined> = {},
  args: string[] = ['sync']
): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      cwd: dir,
      env: baseEnv(env),
    });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    child.on('exit', (code) => resolve({ code, out }));
  });
}

function spawnCli(
  env: Record<string, string | undefined> = {},
  args: string[] = ['sync']
): { child: ChildProcess; done: Promise<RunResult> } {
  const child = spawn(process.execPath, [CLI, ...args], {
    cwd: dir,
    env: baseEnv(env),
  });
  let out = '';
  child.stdout!.on('data', (d) => (out += d));
  child.stderr!.on('data', (d) => (out += d));
  const done = new Promise<RunResult>((resolve) =>
    child.on('exit', (code) => resolve({ code, out }))
  );
  return { child, done };
}

function clearHold(): void {
  if (!dir) return;
  for (const f of ['.cg-hold-reached', '.cg-hold-release']) {
    try {
      fs.rmSync(path.join(dir, f));
    } catch {
      /* absent */
    }
  }
}

function reapChildIfAlive(child: ChildProcess): void {
  if (child.exitCode !== null || child.signalCode !== null) return;
  try {
    child.kill('SIGCONT');
  } catch {
    /* already exited */
  }
  try {
    child.kill('SIGKILL');
  } catch {
    /* already exited */
  }
}

async function waitForFile(p: string, timeoutMs: number): Promise<void> {
  const t0 = Date.now();
  while (!fs.existsSync(p)) {
    if (Date.now() - t0 > timeoutMs) throw new Error(`timeout waiting for ${p}`);
    await sleep(60);
  }
}

let touchCounter = 0;
function touchRepoFile(relPath: string, tag: string): void {
  touchCounter++;
  const full = path.join(dir, relPath);
  fs.appendFileSync(full, `// ${tag}-${touchCounter}\n`);
  const future = new Date(Date.now() + touchCounter * 1000);
  fs.utimesSync(full, future, future);
}

async function regQuery<T>(sqlWithRegSchema: (qReg: string) => string, params: unknown[] = []): Promise<T[]> {
  const qReg = quotePgSchema(toPgRegistrySchema(regDb));
  const res = await oraclePool!.query(sqlWithRegSchema(qReg), params);
  return res.rows as T[];
}

async function graphQuery<T>(sqlWithGraphSchema: (qGraph: string) => string, params: unknown[] = []): Promise<T[]> {
  const qGraph = quotePgSchema(graphDb);
  const res = await oraclePool!.query(sqlWithGraphSchema(qGraph), params);
  return res.rows as T[];
}

async function formatMatrixDiagnostics(label: string): Promise<string> {
  const parts: string[] = [`[diag:${label}] graphDb=${graphDb} regDb=${regDb}`];
  try {
    const jobs = await regQuery<{
      job_id: string;
      state: string;
      epoch: number;
      error_stage: string | null;
      error_message: string | null;
    }>(
      (qReg) =>
        `SELECT job_id, state, epoch, error_stage, error_message
         FROM ${qReg}.index_jobs
         WHERE repo_id = $1
         ORDER BY created_at DESC, epoch DESC
         LIMIT 5`,
      [REPO]
    );
    parts.push(`index_jobs=${JSON.stringify(jobs)}`);
  } catch (err) {
    parts.push(`regDb query failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  const g = SpannerStore.open(pgGraphConfig(graphDb));
  try {
    const counts = await g.getNodeAndEdgeCount();
    const fence = await g.getMetadata(`writer_epoch:${REPO}`);
    parts.push(`graphDb counts=${JSON.stringify(counts)} fence=${String(fence)}`);
  } catch (err) {
    parts.push(`graphDb query failed: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    await g.close().catch(() => undefined);
  }
  return parts.join(' | ');
}

function expectCleanBinding(): void {
  const parsed = JSON.parse(
    fs.readFileSync(path.join(dir, 'spannercg.json'), 'utf-8')
  ) as Record<string, unknown>;
  expect(parsed.repoId).toBe(REPO);
  expect(parsed).not.toHaveProperty('spanner');
  expect(parsed).not.toHaveProperty('registry');
}

/** The convergence oracle every scenario ends with. */
async function convergedOracle(): Promise<void> {
  const heal = await runCli();
  expect(heal.code, `heal run failed:\n${heal.out}`).toBe(0);
  const again = await runCli();
  expect(again.code, `convergent second run failed:\n${again.out}`).toBe(0);
  expect(again.out).toMatch(/already up to date|0 unchanged|pushed 0|unchanged\)/);

  const g = SpannerStore.open(pgGraphConfig(graphDb));
  const reg = RegistryStore.open(pgRegistryCoords(regDb));
  try {
    const counts = await g.getNodeAndEdgeCount();
    expect(counts.nodes).toBeGreaterThan(0);
    const remoteUnresolved = await g.getUnresolvedReferencesCount();
    const pgDump = await g.dumpGraphForVerification();

    const { db: localDb } = createDatabase(path.join(dir, '.spannercg', 'spannercg.db'), {
      readOnly: true,
    });
    try {
      const localCnt = (t: string) =>
        Number((localDb.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n);
      expect(counts.nodes).toBe(localCnt('nodes'));
      expect(counts.edges).toBe(localCnt('edges'));
      expect(remoteUnresolved).toBe(localCnt('unresolved_refs'));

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
      expect(pgDump.nodes).toEqual(localNodes);
      expect(pgDump.edges).toEqual(localEdges);
    } finally {
      localDb.close();
    }

    const receiptsMap = await reg.getRegistryFiles(REPO);
    expect(receiptsMap.size).toBe(3);
    for (const [, fp] of receiptsMap) {
      expect(fp).not.toBe(PENDING_RECEIPT_FINGERPRINT);
    }

    const repoRow = await reg.getRepo(REPO);
    expect(repoRow).not.toBeNull();
    expect(repoRow!.active_job_id).toBeNull();

    const recentJobs = await reg.listRecentJobs(REPO, 1);
    expect(recentJobs).toHaveLength(1);
    expect(recentJobs[0]!.state).toBe('DONE');

    await sampledRowOracle({
      localDbPath: path.join(dir, '.spannercg', 'spannercg.db'),
      gq: createRowOracleQueryFn(oraclePool!, graphDb),
      rq: createRowOracleQueryFn(oraclePool!, toPgRegistrySchema(regDb)),
      repoId: REPO,
      extractorVersion: EXTRACTOR_VERSION,
      n: 30,
    });

    expect(fs.existsSync(egressLog)).toBe(false);
  } finally {
    await g.close().catch(() => undefined);
    await reg.close().catch(() => undefined);
  }
}

beforeAll(async () => {
  pgEnv = await requirePg();
  oraclePool = createScopedPgPool(pgEnv.appUrl, { max: 4 });
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-matrix-pg-'));
  scratchHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-matrix-pg-home-'));
  egressLog = path.join(scratchHome, 'egress-violations.jsonl');

  const suffix = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
  graphDb = `cg-it-mx-${suffix}`;
  regDb = `reg-it-mx-${suffix}`;

  // Cross-file call chain (m2 -> m1 -> m0) so takeover healing exercises
  // incoming cross-file edge restoration (`restoreIncomingEdges`) as well as node/file slabs.
  fs.writeFileSync(
    path.join(dir, 'm0.ts'),
    'export function f0(): number {\n  return 0;\n}\n'
  );
  fs.writeFileSync(
    path.join(dir, 'm1.ts'),
    "import { f0 } from './m0';\nexport function f1(): number {\n  return f0() + 1;\n}\n"
  );
  fs.writeFileSync(
    path.join(dir, 'm2.ts'),
    "import { f1 } from './m1';\nexport function f2(): number {\n  return f1() + 2;\n}\n"
  );
  fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId: REPO }));
  const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'pipe' });
  git('init', '-q');
  git('add', '-A');
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init');

  // Pre-create persistent `.spannercg/` workbench mode before running onboarding `index`.
  const boot = await CodeGraph.init(dir, { index: false });
  boot.destroy();

  execFileSync(process.execPath, [CLI, 'index'], {
    cwd: dir,
    env: baseEnv(),
    stdio: 'pipe',
    timeout: 90_000,
  });
}, 120_000);

afterAll(async () => {
  if (dir) clearHold();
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

describePg('failure-domain matrix (real process kills & zombie fencing, live PostgreSQL)', () => {
  it('F12: 90-day ledger retention index & cascading FKs exist in PostgreSQL DDL and purge expired terminal jobs', async () => {
    const ddl = renderPostgresRegistryDdl('codegraph_registry').join('\n');
    expect(ddl).toContain('idx_index_jobs_repo_created');
    expect(ddl).toMatch(/REFERENCES\s+"codegraph_registry"\.index_jobs\s*\(repo_id,\s*job_id\)\s*ON\s+DELETE\s+CASCADE/);
    expect(DEFAULT_PG_JOB_RETENTION_MS).toBe(90 * 24 * 60 * 60 * 1000);

    // Seed an expired (91-day-old) terminal DONE job row and verify the next claimed
    // CLI sync opportunistically purges it (+ cascaded job_events) during claim().
    const oldJobId = '00000000-0000-4000-8000-000000000091';
    await regQuery(
      (qReg) =>
        `INSERT INTO ${qReg}.index_jobs (
           repo_id, job_id, epoch, kind, target_sha, state, created_at, finished_at
         )
         VALUES ($1, $2, 0, 'sync', 'old', 'DONE', clock_timestamp() - INTERVAL '91 days', clock_timestamp() - INTERVAL '91 days')`,
      [REPO, oldJobId]
    );
    await regQuery(
      (qReg) =>
        `INSERT INTO ${qReg}.job_events (repo_id, job_id, seq, at_time, from_state, to_state, detail)
         VALUES ($1, $2, 1, clock_timestamp() - INTERVAL '91 days', NULL, 'DONE', 'expired')`,
      [REPO, oldJobId]
    );

    const r = await runCli();
    expect(r.code, r.out).toBe(0);

    const remaining = await regQuery<{ job_id: string }>(
      (qReg) => `SELECT job_id FROM ${qReg}.index_jobs WHERE repo_id = $1 AND job_id = $2`,
      [REPO, oldJobId]
    );
    expect(remaining).toHaveLength(0);
    const remainingEvents = await regQuery<{ seq: number }>(
      (qReg) => `SELECT seq FROM ${qReg}.job_events WHERE repo_id = $1 AND job_id = $2`,
      [REPO, oldJobId]
    );
    expect(remainingEvents).toHaveLength(0);
  }, 60_000);

  it('F1/F14: dies right after claiming (after-claim) — zero residue, immediate rerun refused, one-TTL takeover', async () => {
    const f1TtlMs = 8_000;
    const receiptsBefore = Number(
      (
        await regQuery<{ n: number }>(
          (qReg) => `SELECT COUNT(*) AS n FROM ${qReg}.registry_files WHERE repo_id = $1`,
          [REPO]
        )
      )[0]!.n
    );

    const r = await runCli({
      SPANNERCG_TEST_CRASH_AT: 'after-claim',
      SPANNERCG_JOB_TTL_MS: String(f1TtlMs),
    });
    expect(r.code).toBe(43);

    const jobs = await regQuery<{ state: string }>(
      (qReg) => `SELECT state FROM ${qReg}.index_jobs WHERE repo_id = $1`,
      [REPO]
    );
    expect(jobs.some((j) => j.state === 'PENDING')).toBe(true);

    const receiptsAfter = Number(
      (
        await regQuery<{ n: number }>(
          (qReg) => `SELECT COUNT(*) AS n FROM ${qReg}.registry_files WHERE repo_id = $1`,
          [REPO]
        )
      )[0]!.n
    );
    expect(receiptsAfter).toBe(receiptsBefore);

    // Immediate rerun is refused while claim-time heartbeat is fresh (F14).
    const refused = await runCli({ SPANNERCG_JOB_TTL_MS: String(f1TtlMs) });
    expect(refused.out).toMatch(/already running/);

    await sleep(f1TtlMs + 800);
    await convergedOracle();
  }, 120_000);

  it('F1b: dies after persisting plan (after-plan) and at slab 1 (graph-slab:1) — planned files heal cleanly', async () => {
    touchRepoFile('m0.ts', 'f1b-plan');
    touchRepoFile('m1.ts', 'f1b-plan');

    const rPlan = await runCli({ SPANNERCG_TEST_CRASH_AT: 'after-plan' });
    expect(rPlan.code).toBe(43);

    const activeRepo = (
      await regQuery<{ active_job_id: string | null }>(
        (qReg) => `SELECT active_job_id FROM ${qReg}.repos WHERE repo_id = $1`,
        [REPO]
      )
    )[0]!;
    expect(activeRepo.active_job_id).not.toBeNull();
    const planned = await regQuery<{ file_path: string }>(
      (qReg) =>
        `SELECT file_path
         FROM ${qReg}.job_planned_files
         WHERE repo_id = $1 AND job_id = $2
         ORDER BY seq ASC`,
      [REPO, activeRepo.active_job_id]
    );
    expect(planned.map((p) => p.file_path).sort()).toEqual(['m0.ts', 'm1.ts']);

    await sleep(TTL_MS + 800);
    await convergedOracle();

    // Crash at graph-slab:1 (before first slab commits) and verify subsequent sync heals 100%.
    touchRepoFile('m1.ts', 'f1b-slab1');
    touchRepoFile('m2.ts', 'f1b-slab1');
    const rSlab1 = await runCli({ SPANNERCG_TEST_CRASH_AT: 'graph-slab:1' });
    expect(rSlab1.code).toBe(43);
    await sleep(TTL_MS + 800);
    await convergedOracle();
  }, 120_000);

  it('F2: dies mid-graph-push (graph-slab:2) — receipts and planned-file heal bound the remainder', async () => {
    touchRepoFile('m0.ts', 'f2');
    touchRepoFile('m1.ts', 'f2');
    touchRepoFile('m2.ts', 'f2');

    const r = await runCli({ SPANNERCG_TEST_CRASH_AT: 'graph-slab:2' });
    expect(r.code).toBe(43); // died after slab 1 of 3 committed
    await sleep(TTL_MS + 800);
    await convergedOracle();
  }, 120_000);

  it('F3: dies between pushes (between-pushes) — registry receipt wall drives the heal', async () => {
    const oldFp = (
      await regQuery<{ fingerprint: string }>(
        (qReg) =>
          `SELECT fingerprint FROM ${qReg}.registry_files WHERE repo_id = $1 AND file_path = 'm1.ts'`,
        [REPO]
      )
    )[0]!.fingerprint;

    touchRepoFile('m1.ts', 'f3');
    const r = await runCli({ SPANNERCG_TEST_CRASH_AT: 'between-pushes' });
    expect(r.code).toBe(43);

    // Graph got m1.ts, while registry receipt for m1.ts is still at oldFp!
    const midFp = (
      await regQuery<{ fingerprint: string }>(
        (qReg) =>
          `SELECT fingerprint FROM ${qReg}.registry_files WHERE repo_id = $1 AND file_path = 'm1.ts'`,
        [REPO]
      )
    )[0]!.fingerprint;
    expect(midFp).toBe(oldFp);

    await sleep(TTL_MS + 800);
    await convergedOracle();

    const healedFp = (
      await regQuery<{ fingerprint: string }>(
        (qReg) =>
          `SELECT fingerprint FROM ${qReg}.registry_files WHERE repo_id = $1 AND file_path = 'm1.ts'`,
        [REPO]
      )
    )[0]!.fingerprint;
    expect(healedFp).not.toBe(oldFp);
  }, 120_000);

  it('F4: dies mid-registry-push (registry-request:1 & registry-request:2) — atomic groups & pending sentinels heal cleanly', async () => {
    const beforeRows = await regQuery<{ file_path: string; fingerprint: string }>(
      (qReg) =>
        `SELECT file_path, fingerprint
         FROM ${qReg}.registry_files
         WHERE repo_id = $1 AND file_path IN ('m0.ts', 'm2.ts')`,
      [REPO]
    );
    const beforeFp = new Map(beforeRows.map((r) => [r.file_path, r.fingerprint]));

    touchRepoFile('m0.ts', 'f4');
    touchRepoFile('m2.ts', 'f4');

    // (a) Crash at registry-request:1 — 0 of 2 registry groups committed yet.
    const r1 = await runCli({ SPANNERCG_TEST_CRASH_AT: 'registry-request:1' });
    expect(r1.code).toBe(43);
    const afterR1 = await regQuery<{ file_path: string; fingerprint: string }>(
      (qReg) =>
        `SELECT file_path, fingerprint
         FROM ${qReg}.registry_files
         WHERE repo_id = $1 AND file_path IN ('m0.ts', 'm2.ts')`,
      [REPO]
    );
    expect(afterR1.filter((row) => row.fingerprint !== beforeFp.get(row.file_path))).toHaveLength(0);

    await sleep(TTL_MS + 800);

    // (b) Crash at registry-request:2 — exactly 1 of 2 file groups committed atomically!
    const r2 = await runCli({ SPANNERCG_TEST_CRASH_AT: 'registry-request:2' });
    expect(r2.code).toBe(43);
    const afterR2 = await regQuery<{ file_path: string; fingerprint: string }>(
      (qReg) =>
        `SELECT file_path, fingerprint
         FROM ${qReg}.registry_files
         WHERE repo_id = $1 AND file_path IN ('m0.ts', 'm2.ts')`,
      [REPO]
    );
    expect(afterR2.filter((row) => row.fingerprint !== beforeFp.get(row.file_path))).toHaveLength(1);

    // Also stamp a synthetic `__pending__` sentinel receipt on `m1.ts` (simulating an
    // interrupted two-phase oversized file split) and prove `sync` heals both!
    await regQuery(
      (qReg) =>
        `UPDATE ${qReg}.registry_files
         SET fingerprint = $2
         WHERE repo_id = $1 AND file_path = 'm1.ts'`,
      [REPO, PENDING_RECEIPT_FINGERPRINT]
    );

    await sleep(TTL_MS + 800);
    await convergedOracle();
  }, 120_000);

  it('F5: dies before the commit point (before-commit) — next run no-ops and flips head_sha/DONE', async () => {
    touchRepoFile('m0.ts', 'f5');
    const r = await runCli({ SPANNERCG_TEST_CRASH_AT: 'before-commit' });
    expect(r.code).toBe(43);
    const shaBefore = (
      await regQuery<{ head_sha: string | null }>(
        (qReg) => `SELECT head_sha FROM ${qReg}.repos WHERE repo_id = $1`,
        [REPO]
      )
    )[0]!.head_sha;

    await sleep(TTL_MS + 800);
    await convergedOracle();

    const shaAfter = (
      await regQuery<{ head_sha: string | null }>(
        (qReg) => `SELECT head_sha FROM ${qReg}.repos WHERE repo_id = $1`,
        [REPO]
      )
    )[0]!.head_sha;
    expect(shaAfter).not.toBeNull();
    expect(shaAfter).toBe(shaBefore);
  }, 120_000);

  it('F6: SIGSTOP zombie across PUSH_GRAPH and PUSH_REGISTRY — fenced on resume, successor owns the world', async () => {
    // Stage 1: Zombie frozen mid-PUSH_GRAPH (`graph-slab`)
    clearHold();
    touchRepoFile('m1.ts', 'f6-graph');
    const a = spawnCli({ SPANNERCG_TEST_HOLD_AT: 'graph-slab' });
    try {
      await waitForFile(path.join(dir, '.cg-hold-reached'), 30_000);
      a.child.kill('SIGSTOP'); // freeze worker + heartbeat timer
      await sleep(TTL_MS + 1_200); // heartbeat expires on server clock
      const b = await runCli(); // successor takes over, heals, and commits DONE
      expect(b.code, b.out).toBe(0);
      a.child.kill('SIGCONT'); // thaw zombie
      fs.writeFileSync(path.join(dir, '.cg-hold-release'), '1');
      const ra = await a.done;
      expect(ra.out).toMatch(/fenced|taken over|self-fence|backed off safely/);
    } finally {
      reapChildIfAlive(a.child);
      clearHold();
    }
    const graphStageJobs = await regQuery<{ state: string }>(
      (qReg) =>
        `SELECT state
         FROM ${qReg}.index_jobs
         WHERE repo_id = $1
         ORDER BY created_at DESC, epoch DESC
         LIMIT 2`,
      [REPO]
    );
    expect(graphStageJobs.map((j) => j.state).sort()).toEqual(['ABANDONED', 'DONE']);
    await convergedOracle();

    // Stage 2: Zombie frozen mid-PUSH_REGISTRY (`registry-request`)
    touchRepoFile('m0.ts', 'f6-reg');
    touchRepoFile('m2.ts', 'f6-reg');
    const aReg = spawnCli({ SPANNERCG_TEST_HOLD_AT: 'registry-request' });
    try {
      await waitForFile(path.join(dir, '.cg-hold-reached'), 30_000);
      aReg.child.kill('SIGSTOP');
      await sleep(TTL_MS + 1_200);
      const bReg = await runCli();
      expect(bReg.code, bReg.out).toBe(0);
      aReg.child.kill('SIGCONT');
      fs.writeFileSync(path.join(dir, '.cg-hold-release'), '1');
      const raReg = await aReg.done;
      expect(raReg.out).toMatch(/fenced|taken over|self-fence|backed off safely/);
    } finally {
      reapChildIfAlive(aReg.child);
      clearHold();
    }
    const regStageJobs = await regQuery<{ state: string }>(
      (qReg) =>
        `SELECT state
         FROM ${qReg}.index_jobs
         WHERE repo_id = $1
         ORDER BY created_at DESC, epoch DESC
         LIMIT 2`,
      [REPO]
    );
    expect(regStageJobs.map((j) => j.state).sort()).toEqual(['ABANDONED', 'DONE']);
    await convergedOracle();
  }, 120_000);

  it('F7: claim race — held claimant (after-plan) excludes rival writer, release converges', async () => {
    clearHold();
    touchRepoFile('m2.ts', 'f7');
    const a = spawnCli({ SPANNERCG_TEST_HOLD_AT: 'after-plan' });
    try {
      await waitForFile(path.join(dir, '.cg-hold-reached'), 30_000);
      const b = await runCli();
      expect(b.out).toMatch(/already running/);
      fs.writeFileSync(path.join(dir, '.cg-hold-release'), '1');
      const ra = await a.done;
      expect(ra.code, ra.out).toBe(0);
    } finally {
      reapChildIfAlive(a.child);
      clearHold();
    }
    await convergedOracle();
  }, 120_000);

  it('F9: repeated FAILED is a queryable pattern with redacted forensics, then heals immediately', async () => {
    touchRepoFile('m0.ts', 'f9');
    for (let i = 0; i < 2; i++) {
      const r = await runCli({ SPANNERCG_TEST_REGISTRY_FAIL_AFTER: '0' });
      expect(r.out).toMatch(/FAIL_AFTER tripped|Could not update the remote codebase knowledge/);
      if (pgEnv.appPassword) {
        expect(r.out).not.toContain(pgEnv.appPassword);
      }
    }
    const failed = await regQuery<{ error_stage: string; error_message: string | null }>(
      (qReg) =>
        `SELECT error_stage, error_message
         FROM ${qReg}.index_jobs
         WHERE repo_id = $1 AND state = 'FAILED' AND error_stage = 'PUSH_REGISTRY'`,
      [REPO]
    );
    expect(failed.length).toBeGreaterThanOrEqual(2);
    if (pgEnv.appPassword) {
      for (const row of failed) {
        expect(row.error_message ?? '').not.toContain(pgEnv.appPassword);
      }
    }
    // FAILED clears active_job_id immediately — no TTL sleep required before heal!
    await convergedOracle();
  }, 120_000);

  it('F10: registry unreachable or rejected at start — hard refusal, graph untouched, credentials redacted', async () => {
    touchRepoFile('m1.ts', 'f10');
    const g = SpannerStore.open(pgGraphConfig(graphDb));
    const before = await g.getNodeAndEdgeCount();
    const beforeFiles = await graphQuery<{ path: string; content_hash: string }>(
      (qGraph) => `SELECT path, content_hash FROM ${qGraph}.files ORDER BY path ASC`
    );

    // (a) Unreachable loopback PostgreSQL port with embedded password -> zero writes, password redacted.
    const rUnreachable = await runCli({
      SPANNERCG_POSTGRES_URL:
        'postgresql://cg_app:secret_f10_pw@127.0.0.1:1/spannercg?connect_timeout=1',
    });
    expect(rUnreachable.out).not.toMatch(/Remote codebase knowledge: updated [1-9]/);
    expect(rUnreachable.out).not.toContain('secret_f10_pw');

    // (b) Live PostgreSQL endpoint, but invalid registry target rejected at RegistryStore.openOrCreate
    //     BEFORE any claim -> graph schema MUST remain 100% untouched ("no ledger => no writes anywhere").
    const rBadReg = await runCli({
      SPANNERCG_REGISTRY_DATABASE: 'pg_forbidden_sys',
    });
    expect(rBadReg.out).not.toMatch(/Remote codebase knowledge: updated [1-9]/);

    const after = await g.getNodeAndEdgeCount();
    const afterFiles = await graphQuery<{ path: string; content_hash: string }>(
      (qGraph) => `SELECT path, content_hash FROM ${qGraph}.files ORDER BY path ASC`
    );
    await g.close();
    expect(after).toEqual(before);
    expect(afterFiles).toEqual(beforeFiles);

    await convergedOracle();
  }, 120_000);

  it('#38: out-of-band damage — sync is blind (as designed); drop-repo + index rebuilds', async () => {
    // Delete m0.ts's graph nodes while keeping its `files` fingerprint row intact.
    const nodeRows = await graphQuery<{ id: string }>(
      (qGraph) => `SELECT id FROM ${qGraph}.nodes WHERE file_path = 'm0.ts'`
    );
    expect(nodeRows.length).toBeGreaterThan(0);

    await graphQuery(
      (qGraph) => `DELETE FROM ${qGraph}.nodes WHERE file_path = 'm0.ts'`
    );

    const plain = await runCli();
    expect(plain.code).toBe(0);
    expect(plain.out).toMatch(/already up to date|pushed 0|unchanged\)/);

    const damaged = await graphQuery<{ n: number }>(
      (qGraph) => `SELECT COUNT(*) AS n FROM ${qGraph}.nodes WHERE file_path = 'm0.ts'`
    );
    expect(Number(damaged[0]!.n)).toBe(0);

    // Repair ritual: drop-repo (drops graph schema + purges registry rows; keeps spannercg.json identity) + index.
    const dropped = await runCli({}, ['drop-repo', REPO, '--yes']);
    expect(dropped.code, dropped.out).toBe(0);
    expectCleanBinding();

    const rebuilt = await runCli({}, ['index']);
    expect(rebuilt.code, rebuilt.out).toBe(0);

    const repaired = await graphQuery<{ n: number }>(
      (qGraph) => `SELECT COUNT(*) AS n FROM ${qGraph}.nodes WHERE file_path = 'm0.ts'`
    );
    expect(Number(repaired[0]!.n)).toBeGreaterThan(0);

    await convergedOracle();
  }, 120_000);

  it('#37: artifact-less sync over a SCIP-covered graph is refused (exit 1) even with stale local stamps', async () => {
    const setLocalStamp = (filePath: string, hash: string | null) => {
      const { db } = createDatabase(path.join(dir, '.spannercg', 'spannercg.db'));
      try {
        db.prepare('UPDATE files SET scip_doc_hash = ? WHERE path = ?').run(hash, filePath);
      } finally {
        db.close();
      }
    };

    try {
      await graphQuery(
        (qGraph) => `UPDATE ${qGraph}.files SET scip_doc_hash = 'deadbeef' WHERE path = 'm0.ts'`
      );
      setLocalStamp('m1.ts', 'stale-local-stamp');

      const refused = await runCli();
      expect(refused.code, refused.out).toBe(1);
      expect(refused.out).toMatch(/SCIP|downgrade/);
      expect(refused.out).toMatch(/--no-scip-guard/);

      const acked = await runCli({}, ['sync', '--no-scip-guard']);
      expect(acked.code, acked.out).toBe(0);

      // Verify `sync --no-scip-guard` genuinely re-pushed m0.ts and cleared its remote `deadbeef` stamp.
      const afterAckM0 = await graphQuery<{ scip_doc_hash: string | null }>(
        (qGraph) => `SELECT scip_doc_hash FROM ${qGraph}.files WHERE path = 'm0.ts'`
      );
      expect(afterAckM0[0]?.scip_doc_hash ?? null).toBeNull();
    } finally {
      // Reset ONLY m1.ts's synthetic local/remote stamp so convergedOracle also verifies m0.ts stayed clean.
      setLocalStamp('m1.ts', null);
      await graphQuery(
        (qGraph) => `UPDATE ${qGraph}.files SET scip_doc_hash = NULL WHERE path = 'm1.ts'`
      ).catch(() => undefined);
    }
    await convergedOracle();
  }, 120_000);

  it('#37b: sync --no-local-state fails fast before hydration (exit 1) and forwards --no-scip-guard', async () => {
    try {
      await graphQuery(
        (qGraph) =>
          `UPDATE ${qGraph}.files
           SET scip_doc_hash = CASE path WHEN 'm0.ts' THEN 'deadbeef' WHEN 'm1.ts' THEN 'cafebabe' END
           WHERE path IN ('m0.ts', 'm1.ts')`
      );
      touchRepoFile('m0.ts', 'no-local-state-scip-guard');

      const refused = await runCli({}, ['sync', '--no-local-state']);
      expect(refused.code, refused.out).toBe(1);
      expect(refused.out).not.toMatch(/Hydrated from Spanner/);
      expect(refused.out).toMatch(/--no-scip-guard/);

      // Remote m0.ts must remain untouched after refusal.
      const afterRefusal = await graphQuery<{ scip_doc_hash: string | null }>(
        (qGraph) => `SELECT scip_doc_hash FROM ${qGraph}.files WHERE path = 'm0.ts'`
      );
      expect(afterRefusal[0]?.scip_doc_hash).toBe('deadbeef');

      // Forwarding --no-scip-guard allows the --no-local-state sync to succeed.
      const acked = await runCli({}, ['sync', '--no-local-state', '--no-scip-guard']);
      expect(acked.code, acked.out).toBe(0);
      const afterAck = await graphQuery<{ scip_doc_hash: string | null }>(
        (qGraph) => `SELECT scip_doc_hash FROM ${qGraph}.files WHERE path = 'm0.ts'`
      );
      expect(afterAck[0]?.scip_doc_hash ?? null).toBeNull();
    } finally {
      await graphQuery(
        (qGraph) => `UPDATE ${qGraph}.files SET scip_doc_hash = NULL WHERE path = 'm1.ts'`
      ).catch(() => undefined);
    }
    await convergedOracle();
  }, 120_000);

  it('#37c: artifact_policy=required allows --no-scip-guard for one run and stays required', async () => {
    try {
      await regQuery(
        (qReg) => `UPDATE ${qReg}.repos SET artifact_policy = 'required' WHERE repo_id = $1`,
        [REPO]
      );

      const refused = await runCli();
      expect(refused.code, refused.out).toBe(1);
      expect(refused.out).toMatch(/--no-scip-guard/);

      const acked = await runCli({}, ['sync', '--no-scip-guard']);
      expect(acked.code, acked.out).toBe(0);

      const rows = await regQuery<{ artifact_policy: string }>(
        (qReg) => `SELECT artifact_policy FROM ${qReg}.repos WHERE repo_id = $1`,
        [REPO]
      );
      expect(rows[0]?.artifact_policy).toBe('required');
    } finally {
      await regQuery(
        (qReg) => `UPDATE ${qReg}.repos SET artifact_policy = 'optional' WHERE repo_id = $1`,
        [REPO]
      ).catch(() => undefined);
    }
    await convergedOracle();
  }, 120_000);

  it('F11: purge removes one repo bottom-up, neighbors untouched, and rebuild fast-forwards over surviving graph fence', async () => {
    const reg = RegistryStore.open(pgRegistryCoords(regDb));
    const g = SpannerStore.open(pgGraphConfig(graphDb));
    try {
      const priorGraphFence = Number((await g.getMetadata(`writer_epoch:${REPO}`)) ?? 0);
      expect(priorGraphFence).toBeGreaterThanOrEqual(1);

      await reg.ensureRepo('acme/neighbor', { graphDatabase: 'cg-n' });
      await reg.purgeRepo(REPO);

      expect(await reg.getRepo(REPO)).toBeNull();
      expect(await reg.countRepoData(REPO)).toEqual({
        files: 0,
        defs: 0,
        refs: 0,
        jobs: 0,
      });
      expect(await reg.getRepo('acme/neighbor')).not.toBeNull();

      // Rebuild via `sync`: registry was purged while graph survived with priorGraphFence,
      // so `pushToSpanner` fast-forwards `writer_epoch` above `priorGraphFence` seamlessly!
      const rebuild = await runCli();
      expect(rebuild.code, rebuild.out).toBe(0);
      expect(rebuild.out).not.toMatch(/Could not update the remote codebase knowledge/);

      const rebuiltRepo = await reg.getRepo(REPO);
      expect(rebuiltRepo).not.toBeNull();
      expect(rebuiltRepo!.writer_epoch).toBeGreaterThan(priorGraphFence);
    } finally {
      await g.close().catch(() => undefined);
      await reg.close().catch(() => undefined);
    }
    await convergedOracle();
  }, 120_000);

  it('#58: onboarding gate — DONE refuses index, drop-repo reopens, interrupted index resumes', async () => {
    const gated = await runCli({}, ['index']);
    if (gated.code !== 1) {
      const diag = await formatMatrixDiagnostics('#58-gated');
      expect(gated.code, `${gated.out}\n${diag}`).toBe(1);
    }
    expect(gated.code, gated.out).toBe(1);
    expect(gated.out).toMatch(/already has remote codebase knowledge/);
    expect(gated.out).toMatch(/drop-repo/);

    // `sync` is the daily driver — onboarding gate does not block it.
    const daily = await runCli();
    expect(daily.code, daily.out).toBe(0);

    // Sanctioned rebuild: drop-repo + index.
    const dropped = await runCli({}, ['drop-repo', REPO, '--yes']);
    expect(dropped.code, dropped.out).toBe(0);
    expectCleanBinding();

    // Onboarding `index` dies mid-flight (`after-claim`), leaving an interrupted job.
    const crashed = await runCli({ SPANNERCG_TEST_CRASH_AT: 'after-claim' }, ['index']);
    expect(crashed.code).toBe(43);
    await sleep(TTL_MS + 800);

    // Re-running `index` announces and resumes the interrupted build to completion.
    const resumed = await runCli({}, ['index']);
    expect(resumed.code, resumed.out).toBe(0);
    expect(resumed.out).toMatch(/Resuming the interrupted knowledge build/);

    await convergedOracle();
  }, 120_000);
});

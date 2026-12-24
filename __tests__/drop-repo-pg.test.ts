/**
 * PostgreSQL Parity Port of `__tests__/drop-repo-omni.test.ts`
 * (`__tests__/drop-repo-pg.test.ts`).
 *
 * Verifies the complete `drop-repo` contract against a LIVE PostgreSQL 18+
 * server under the non-superuser `pgEnv.appUrl` role with `egress-guard.cjs`
 * enforced in-process and across child CLI runs:
 *   1. Every registry table is emptied for the dropped repo (`registry_files`,
 *      `symbol_defs`, `symbol_refs`, `index_jobs`, `job_planned_files`,
 *      `job_events`, and `repos` last), while `DROP SCHEMA IF EXISTS ... CASCADE`
 *      tears down the per-repo graph schema atomically (`to_regnamespace` -> `null`).
 *   2. A sibling repo on the same PostgreSQL database & registry catalog is
 *      100% untouched (both registry rows and sibling `cg-*` graph schema).
 *   3. Committed `spannercg.json` (`repoId` + `exclude`) survives untouched,
 *      while legacy `spanner`/`registry` coordinate blocks are stripped in place.
 *   4. A live writer (fresh heartbeat) blocks `executeDropRepo` without
 *      touching remote rows or local `spannercg.json`; terminal state clears the block.
 *   5. Re-running `drop-repo` converges idempotently (including killed-mid-drop
 *      shape AND Omni-style `createGraph` verification callback).
 *   6. Immediate CLI `spannercg index` under the exact same repo slug after
 *      `spannercg drop-repo --yes` starts cleanly at `writer_epoch = 1` with
 *      zero zombie state while sibling repos stay isolated.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { quotePgSchema, toPgRegistrySchema } from '../src/backends/postgres/pg-ident';
import { closeAllPostgresPools } from '../src/backends/postgres/pg-pool';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { executeDropRepo, planDropRepo } from '../src/registry/drop-repo';
import { JobLedger, newJobId } from '../src/registry/job-ledger';
import {
  RegistryStore,
  type RegistryConfig,
  type RegistryFileBundle,
} from '../src/registry/registry-store';
import {
  createScopedPgPool,
  describePg,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const CLI_BIN = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

const RUN = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
const REG_DB = `reg-drop-${RUN}`;
const GRAPH_A = `cg-dropa-${RUN}`;
const GRAPH_B = `cg-dropb-${RUN}`;
const REPO_A = 'acme/serviceA';
const REPO_B = 'acme/serviceB';

const hash = (s: string): Buffer => Buffer.from(s.padEnd(32, '0').slice(0, 32));

function bundles(prefix: string): RegistryFileBundle[] {
  return [0, 1, 2].map((i) => ({
    path: `${prefix}/f${i}.ts`,
    fingerprint: `fp-${prefix}-${i}`,
    defs: [
      {
        symbolHash: hash(`${prefix}d${i}a`),
        symbolNorm: `${prefix}.sym${i}`,
        symbolFull: `${prefix}.sym${i}().`,
        nodeId: `n${i}`,
        kind: 'function',
      },
      {
        symbolHash: hash(`${prefix}d${i}b`),
        symbolNorm: `${prefix}.other${i}`,
        symbolFull: `${prefix}.other${i}().`,
        nodeId: `m${i}`,
        kind: 'function',
      },
    ],
    refs: [
      {
        symbolHash: hash(`${prefix}d${i}a`),
        symbolNorm: `${prefix}.sym${i}`,
        symbolFull: `${prefix}.sym${i}().`,
        edgeKind: 'calls',
        nodeId: `r${i}`,
        occCount: 2,
        firstLine: 4,
      },
    ],
  }));
}

let pgEnv!: PgTestEnvironment;
let reg: RegistryStore | undefined;
let repoDir: string | undefined;
let legacyDir: string | undefined;
const extraGraphSchemas = new Set<string>();

function graphCfg(database: string): SpannerStoreOptions {
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  };
}

function regCfg(database: string): RegistryConfig {
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  } as unknown as RegistryConfig;
}

/**
 * Seed one repo end-to-end: graph schema (`files`, `file_contents`, `nodes`),
 * registry catalog row + symbol bundles + a terminal `DONE` job with planned
 * files & events so all 7 registry tables hold rows for the repo.
 */
async function seedRepo(
  regStore: RegistryStore,
  repoId: string,
  graphDb: string,
  prefix: string
): Promise<void> {
  const g = await SpannerStore.create(graphCfg(graphDb));
  try {
    await g.storeFileBundles([
      {
        file: {
          path: `${prefix}/f0.ts`,
          contentHash: 'h0',
          language: 'typescript',
          size: 10,
          modifiedAt: 1,
          indexedAt: 1,
          nodeCount: 1,
        },
        nodes: [
          {
            id: `${prefix}-n0`,
            kind: 'function',
            name: 'fn',
            qualifiedName: `${prefix}.fn`,
            filePath: `${prefix}/f0.ts`,
            language: 'typescript',
            startLine: 1,
            endLine: 2,
            startColumn: 0,
            endColumn: 0,
            updatedAt: 1,
          },
        ],
        edges: [],
        refs: [],
      },
    ]);
    await g.putFileContents([
      { path: `${prefix}/f0.ts`, content: 'export function fn() {}\n', contentHash: 'h0' },
    ]);
    await g.setMetadata(`writer_epoch:${repoId}`, '1');
  } finally {
    await g.close().catch(() => undefined);
  }

  await regStore.ensureRepo(repoId, { graphDatabase: graphDb });
  const b = bundles(prefix);
  const existing = await regStore.getExistingSymbolKeys(
    repoId,
    b.map((x) => x.path)
  );
  await regStore.pushFileBundles(repoId, b, [], existing);

  const ledger = new JobLedger(regStore);
  const claim = await ledger.claim({
    repoId,
    jobId: newJobId(),
    kind: 'index',
    targetSha: 'a'.repeat(40),
    artifactCarried: false,
  });
  if (!claim.claimed) throw new Error('seed claim failed');
  await ledger.persistPlannedFiles(
    claim.handle,
    b.map((x) => x.path)
  );
  await ledger.transition(claim.handle, 'PENDING', 'PUSH_GRAPH', 'seed');
  await ledger.transition(claim.handle, 'PUSH_GRAPH', 'PUSH_REGISTRY', 'seed');
  const committed = await ledger.commitPoint(claim.handle, {
    targetSha: 'a'.repeat(40),
    artifactCarried: false,
  });
  if (!committed) throw new Error('seed commitPoint failed');
}

async function repoRowCounts(repoId: string) {
  const pool = createScopedPgPool(pgEnv.appUrl, { max: 2 });
  const qReg = quotePgSchema(toPgRegistrySchema(REG_DB));
  try {
    const res = await pool.query<{
      repos: number;
      files: number;
      defs: number;
      refs: number;
      jobs: number;
      planned: number;
      events: number;
    }>(
      `SELECT
         (SELECT COUNT(*) FROM ${qReg}.repos WHERE repo_id = $1) AS repos,
         (SELECT COUNT(*) FROM ${qReg}.registry_files WHERE repo_id = $1) AS files,
         (SELECT COUNT(*) FROM ${qReg}.symbol_defs WHERE repo_id = $1) AS defs,
         (SELECT COUNT(*) FROM ${qReg}.symbol_refs WHERE repo_id = $1) AS refs,
         (SELECT COUNT(*) FROM ${qReg}.index_jobs WHERE repo_id = $1) AS jobs,
         (SELECT COUNT(*) FROM ${qReg}.job_planned_files WHERE repo_id = $1) AS planned,
         (SELECT COUNT(*) FROM ${qReg}.job_events WHERE repo_id = $1) AS events`,
      [repoId]
    );
    return res.rows[0]!;
  } finally {
    await pool.end();
  }
}

async function pgSchemaExists(schemaName: string): Promise<boolean> {
  const pool = createScopedPgPool(pgEnv.appUrl, { max: 1 });
  try {
    const res = await pool.query<{ oid: string | null }>(
      'SELECT to_regnamespace($1)::text AS oid',
      [schemaName]
    );
    return res.rows[0]?.oid != null;
  } finally {
    await pool.end();
  }
}

describePg('drop-repo against live PostgreSQL', () => {
  beforeAll(async () => {
    pgEnv = await requirePg();
    reg = await RegistryStore.openOrCreate(regCfg(REG_DB));
    await seedRepo(reg, REPO_A, GRAPH_A, 'a');
    await seedRepo(reg, REPO_B, GRAPH_B, 'b');

    repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-drop-pg-'));
    fs.writeFileSync(
      path.join(repoDir, 'spannercg.json'),
      JSON.stringify(
        {
          repoId: REPO_A,
          exclude: ['**/testData/'],
        },
        null,
        2
      )
    );

    legacyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-drop-pg-legacy-'));
    fs.writeFileSync(
      path.join(legacyDir, 'spannercg.json'),
      JSON.stringify(
        {
          repoId: REPO_B,
          exclude: ['**/testData/'],
          spanner: { instance: 'postgres', database: GRAPH_B, gcpProjectId: 'postgres' },
          registry: { instance: 'postgres', database: REG_DB, repoId: REPO_B },
        },
        null,
        2
      )
    );
  }, 120_000);

  afterAll(async () => {
    for (const d of [repoDir, legacyDir]) {
      if (d) fs.rmSync(d, { recursive: true, force: true });
    }
    if (!pgEnv) return;
    for (const db of [GRAPH_A, GRAPH_B, ...extraGraphSchemas]) {
      const g = SpannerStore.open(graphCfg(db));
      await g.dropDatabase().catch(() => undefined);
      await g.close().catch(() => undefined);
    }
    const r = RegistryStore.open(regCfg(REG_DB));
    await r.dropDatabase().catch(() => undefined);
    await r.close().catch(() => undefined);
    await reg?.close().catch(() => undefined);
    await closeAllPostgresPools();
    await pgEnv.stop();
  }, 120_000);

  it('drops one repo completely via DROP SCHEMA CASCADE: all 7 registry tables emptied, graph schema physically gone, neighbor + excludes untouched', async () => {
    const beforeA = await repoRowCounts(REPO_A);
    expect(beforeA).toMatchObject({ repos: 1, files: 3, defs: 6, refs: 3, planned: 3 });
    expect(beforeA.jobs).toBeGreaterThan(0);
    expect(beforeA.events).toBeGreaterThan(0);
    expect(await pgSchemaExists(GRAPH_A)).toBe(true);
    expect(await pgSchemaExists(GRAPH_B)).toBe(true);

    const plan = await planDropRepo(reg!, REPO_A);
    expect(plan.repoRowExists).toBe(true);
    expect(plan.graphDatabase).toBe(GRAPH_A);
    expect(plan.liveWriter).toBeNull();
    expect(plan.counts).toMatchObject({ files: 3, defs: 6, refs: 3 });

    // Matches CLI `drop-repo` for non-Omni backends (`createGraph` omitted -> physical DROP SCHEMA CASCADE)
    const result = await executeDropRepo({
      reg: reg!,
      openGraph: async (db) => SpannerStore.open(graphCfg(db)),
      plan,
      unbindRoot: repoDir!,
    });
    expect(result.graphDatabase).toBe('dropped');
    expect(result.registry).toMatchObject({ files: 3, defs: 6, refs: 3 });
    expect(result.unboundKeys).toEqual([]);

    // Registry: every single table (including job_planned_files & job_events cascades) is 0 for REPO_A!
    expect(await repoRowCounts(REPO_A)).toEqual({
      repos: 0,
      files: 0,
      defs: 0,
      refs: 0,
      jobs: 0,
      planned: 0,
      events: 0,
    });

    // Graph schema: physically gone (`to_regnamespace` === null) and `NOT_FOUND` (code 5) on probe!
    expect(await pgSchemaExists(GRAPH_A)).toBe(false);
    const gone = SpannerStore.open(graphCfg(GRAPH_A));
    try {
      await expect(gone.getNodeAndEdgeCount()).rejects.toMatchObject({ grpcCode: 5, code: 5 });
    } finally {
      await gone.close().catch(() => undefined);
    }

    // Neighbor REPO_B & GRAPH_B remain 100% intact!
    expect(await repoRowCounts(REPO_B)).toMatchObject({
      repos: 1,
      files: 3,
      defs: 6,
      refs: 3,
      planned: 3,
    });
    expect(await pgSchemaExists(GRAPH_B)).toBe(true);
    const gb = SpannerStore.open(graphCfg(GRAPH_B));
    try {
      expect((await gb.getNodeAndEdgeCount()).nodes).toBe(1);
      expect((await gb.getFileContents(['b/f0.ts'])).get('b/f0.ts')).toContain('export function fn');
    } finally {
      await gb.close();
    }

    // Committed spannercg.json (`repoId` + `exclude`) untouched
    const cfgAfter = JSON.parse(fs.readFileSync(path.join(repoDir!, 'spannercg.json'), 'utf8'));
    expect(cfgAfter).toEqual({ repoId: REPO_A, exclude: ['**/testData/'] });
  }, 120_000);

  it('re-running the drop converges idempotently (killed-mid-drop shape & createGraph probe path)', async () => {
    const plan = await planDropRepo(reg!, REPO_A, { localGraphDatabase: GRAPH_A });
    expect(plan.repoRowExists).toBe(false);
    const result = await executeDropRepo({
      reg: reg!,
      openGraph: async (db) => SpannerStore.open(graphCfg(db)),
      plan,
      unbindRoot: repoDir!,
    });
    expect(result.registry).toBeNull();
    // `DROP SCHEMA IF EXISTS ... CASCADE` is idempotent on PostgreSQL (`'dropped'`)
    expect(['dropped', 'not-found']).toContain(result.graphDatabase);
    expect(await pgSchemaExists(GRAPH_A)).toBe(false);
    expect(result.unboundKeys).toEqual([]);

    // Also verify `executeDropRepo` WITH `createGraph` (matching `drop-repo-omni.test.ts` signature)
    // verifies 0 nodes and null writer_epoch fence cleanly:
    const withCreateResult = await executeDropRepo({
      reg: reg!,
      openGraph: async (db) => SpannerStore.open(graphCfg(db)),
      createGraph: async (db) => SpannerStore.create(graphCfg(db)),
      plan,
      unbindRoot: repoDir!,
    });
    expect(withCreateResult.graphDatabase).toBe('dropped');
    const cleanShell = SpannerStore.open(graphCfg(GRAPH_A));
    try {
      expect((await cleanShell.getNodeAndEdgeCount()).nodes).toBe(0);
      expect(await cleanShell.getMetadata(`writer_epoch:${REPO_A}`)).toBeNull();
      await cleanShell.dropDatabase();
    } finally {
      await cleanShell.close();
    }

    const cfgAfter = JSON.parse(fs.readFileSync(path.join(repoDir!, 'spannercg.json'), 'utf8'));
    expect(cfgAfter).toEqual({ repoId: REPO_A, exclude: ['**/testData/'] });
  }, 60_000);

  it('a live writer blocks the drop; the block clears when the job terminates and upgrades legacy spannercg.json', async () => {
    const ledger = new JobLedger(reg!);
    const claim = await ledger.claim({
      repoId: REPO_B,
      jobId: newJobId(),
      kind: 'index',
      targetSha: 'b'.repeat(40),
      artifactCarried: false,
    });
    expect(claim.claimed).toBe(true);
    if (!claim.claimed) throw new Error('expected claim');
    await ledger.transition(claim.handle, 'PENDING', 'PUSH_GRAPH', 'live');

    const livePlan = await planDropRepo(reg!, REPO_B);
    expect(livePlan.liveWriter).not.toBeNull();
    await expect(
      executeDropRepo({
        reg: reg!,
        openGraph: async (db) => SpannerStore.open(graphCfg(db)),
        plan: livePlan,
        unbindRoot: legacyDir!,
      })
    ).rejects.toThrow(/indexing run is active/i);

    // Refused drop leaves both PostgreSQL data AND legacy spannercg.json untouched
    expect((await repoRowCounts(REPO_B)).repos).toBe(1);
    expect(await pgSchemaExists(GRAPH_B)).toBe(true);
    const refused = JSON.parse(fs.readFileSync(path.join(legacyDir!, 'spannercg.json'), 'utf8'));
    expect(refused.spanner).toBeDefined();
    expect(refused.registry).toBeDefined();

    // Failing the active job clears the live-writer block
    await ledger.fail(claim.handle, { stage: 'PUSH_GRAPH', message: 'test teardown' });
    const donePlan = await planDropRepo(reg!, REPO_B);
    expect(donePlan.liveWriter).toBeNull();

    const result = await executeDropRepo({
      reg: reg!,
      openGraph: async (db) => SpannerStore.open(graphCfg(db)),
      plan: donePlan,
      unbindRoot: legacyDir!,
    });
    expect(result.graphDatabase).toBe('dropped');
    expect(await repoRowCounts(REPO_B)).toEqual({
      repos: 0,
      files: 0,
      defs: 0,
      refs: 0,
      jobs: 0,
      planned: 0,
      events: 0,
    });
    expect(await pgSchemaExists(GRAPH_B)).toBe(false);

    // Legacy spanner/registry coordinate blocks stripped; repoId + exclude preserved!
    expect(result.unboundKeys.sort()).toEqual(['registry', 'spanner']);
    const upgraded = JSON.parse(fs.readFileSync(path.join(legacyDir!, 'spannercg.json'), 'utf8'));
    expect(upgraded).toEqual({ repoId: REPO_B, exclude: ['**/testData/'] });
  }, 120_000);

  it('supports immediate clean CLI re-index under the exact same repo slug after CLI drop-repo without zombie state, isolating sibling repos', async () => {
    const cliRepoIdA = `acme/clidropa-${RUN}`;
    const cliRepoIdB = `acme/clidropb-${RUN}`;
    const cliGraphA = `cg-acme-clidropa-${RUN}`.slice(0, 30).replace(/-+$/, '');
    const cliGraphB = `cg-acme-clidropb-${RUN}`.slice(0, 30).replace(/-+$/, '');
    extraGraphSchemas.add(cliGraphA);
    extraGraphSchemas.add(cliGraphB);

    const dirA = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-drop-cli-a-'));
    const dirB = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-drop-cli-b-'));
    const xdgHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-drop-cli-xdg-'));
    const egressLog = path.join(xdgHome, 'egress-violations.jsonl');

    const runCli = (cwd: string, args: string[]): string => {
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
      return execFileSync(process.execPath, [CLI_BIN, ...args], {
        cwd,
        encoding: 'utf8',
        env: {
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
          SPANNERCG_REGISTRY_DATABASE: REG_DB,
          ...(isLoopback(pgEnv.host)
            ? {
                NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
                SPANNERCG_EGRESS_LOG: egressLog,
              }
            : {}),
        },
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 90_000,
      });
    };

    const initGitRepo = (root: string, repoId: string, fnName: string): string => {
      fs.writeFileSync(
        path.join(root, 'spannercg.json'),
        JSON.stringify({ repoId, exclude: ['**/snapshots/'] }, null, 2) + '\n'
      );
      fs.writeFileSync(
        path.join(root, 'service.ts'),
        `export function ${fnName}(x: number): number {\n  return x * 2;\n}\n`
      );
      execFileSync('git', ['init', '-q'], { cwd: root, stdio: 'pipe' });
      execFileSync('git', ['add', '-A'], { cwd: root, stdio: 'pipe' });
      execFileSync(
        'git',
        ['-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'v1'],
        { cwd: root, stdio: 'pipe' }
      );
      return execFileSync('git', ['rev-parse', 'HEAD'], {
        cwd: root,
        encoding: 'utf8',
        stdio: 'pipe',
      }).trim();
    };

    try {
      initGitRepo(dirA, cliRepoIdA, 'chargeAlpha');
      const shaB1 = initGitRepo(dirB, cliRepoIdB, 'chargeBeta');

      // Index both repos and advance Repo A to epoch 2 via `sync`
      runCli(dirA, ['index', dirA, '--store-source']);
      runCli(dirB, ['index', dirB, '--store-source']);

      fs.writeFileSync(
        path.join(dirA, 'service.ts'),
        'export function chargeAlpha(x: number): number {\n  return x * 3;\n}\nexport function refundAlpha(): boolean {\n  return true;\n}\n'
      );
      execFileSync('git', ['add', '-A'], { cwd: dirA, stdio: 'pipe' });
      execFileSync(
        'git',
        ['-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'v2'],
        { cwd: dirA, stdio: 'pipe' }
      );
      const shaA2 = execFileSync('git', ['rev-parse', 'HEAD'], {
        cwd: dirA,
        encoding: 'utf8',
        stdio: 'pipe',
      }).trim();

      runCli(dirA, ['sync', dirA, '--store-source']);
      expect((await reg!.getRepo(cliRepoIdA))?.writer_epoch).toBe(2);

      // Drop Repo A via CLI `spannercg drop-repo <repoId> <dir> --yes`
      runCli(dirA, ['drop-repo', cliRepoIdA, dirA, '--yes']);

      // Repo A schema is physically gone (`DROP SCHEMA CASCADE`) and registry purged
      expect(await pgSchemaExists(cliGraphA)).toBe(false);
      expect(await repoRowCounts(cliRepoIdA)).toEqual({
        repos: 0,
        files: 0,
        defs: 0,
        refs: 0,
        jobs: 0,
        planned: 0,
        events: 0,
      });

      // Sibling Repo B is completely unaffected!
      expect(await pgSchemaExists(cliGraphB)).toBe(true);
      expect((await reg!.getRepo(cliRepoIdB))?.head_sha).toBe(shaB1);

      // Immediate clean re-index of Repo A under the EXACT same slug starts fresh at epoch 1!
      runCli(dirA, ['index', dirA, '--no-local-state', '--store-source']);

      expect(await pgSchemaExists(cliGraphA)).toBe(true);
      const reindexedMeta = await reg!.getRepo(cliRepoIdA);
      expect(reindexedMeta).not.toBeNull();
      expect(reindexedMeta!.writer_epoch).toBe(1);
      expect(reindexedMeta!.head_sha).toBe(shaA2);
      expect(reindexedMeta!.active_job_id).toBeNull();

      const reopenedA = SpannerStore.open(graphCfg(cliGraphA));
      try {
        expect(await reopenedA.getMetadata(`writer_epoch:${cliRepoIdA}`)).toBe('1');
        expect((await reopenedA.getNodesByName('refundAlpha')).length).toBe(1);
        expect((await reopenedA.getFileContents(['service.ts'])).get('service.ts')).toContain(
          'refundAlpha'
        );
      } finally {
        await reopenedA.close();
      }

      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      for (const d of [dirA, dirB, xdgHome]) {
        fs.rmSync(d, { recursive: true, force: true });
      }
    }
  }, 180_000);
});

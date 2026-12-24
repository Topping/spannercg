/**
 * PostgreSQL Parity Port of `__tests__/registry-job-lifecycle-omni.test.ts`
 * (`__tests__/registry-job-lifecycle-pg.test.ts` — `REQ-PAR-06`, `REQ-AWS-01..02`, `REQ-SEC-02..03`).
 *
 * Verifies the fused `cg.pushToSpanner()` job lifecycle end-to-end against live
 * PostgreSQL under `egress-guard.cjs` and the non-superuser `pgEnv.appUrl` role:
 *   - Claimed, fenced, heartbeated job progression:
 *     `PENDING -> PUSH_GRAPH -> PUSH_REGISTRY -> DONE` with `head_sha` advanced,
 *     `active_job_id` cleared, graph `writer_epoch:<repoId>` stamped, receipts
 *     written, and complete `job_events` audit trail persisted;
 *   - Convergent second push reporting `0` graph/registry work while recording a
 *     clean `DONE` audit trail;
 *   - Live-job exclusion (#36 case 3) while a rival claimant holds a fresh lease,
 *     and `FAILED` stage forensics + audit trail upon release;
 *   - F16 non-descendant (`git commit --amend`) ancestry refusal followed by full
 *     `planDropRepo` + `executeDropRepo` (`DROP SCHEMA CASCADE` + registry purge)
 *     and clean re-push from epoch 1.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CodeGraph } from '../src/index';
import { __clearAttachCachesForTests } from '../src/db/attach-resolver';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import { executeDropRepo, planDropRepo } from '../src/registry/drop-repo';
import { JobLedger, newJobId } from '../src/registry/job-ledger';
import { RegistryStore, type RegistryConfig } from '../src/registry/registry-store';
import { describePg, requirePg, type PgTestEnvironment } from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

let pgEnv!: PgTestEnvironment;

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

const ENV_KEYS_TO_ISOLATE = [
  'SPANNERCG_SPANNER_BACKEND',
  'SPANNERCG_BACKEND',
  'SPANNERCG_POSTGRES_URL',
  'SPANNERCG_POSTGRES_PASSWORD_CMD',
  'SPANNERCG_SPANNER_DATABASE',
  'SPANNERCG_SPANNER_INSTANCE',
  'SPANNERCG_SPANNER_PROJECT',
  'SPANNERCG_SPANNER_ENDPOINT',
  'SPANNERCG_REGISTRY_DATABASE',
  'SPANNERCG_REGISTRY_REPO_ID',
  'SPANNERCG_JOB_TTL_MS',
  'GOOGLE_APPLICATION_CREDENTIALS',
  'XDG_CONFIG_HOME',
  'APPDATA',
] as const;

beforeAll(async () => {
  pgEnv = await requirePg();
  await initGrammars();
  await loadAllGrammars();
});

afterAll(async () => {
  if (!pgEnv) return;
  await pgEnv.stop();
});

describePg('fused job lifecycle (claimed pushes) against live PostgreSQL', () => {
  it('pushToSpanner runs as a job: DONE, head_sha, receipts, job_events audit trail; live job excludes; F16 drop+rebuild converges', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-joblife-pg-'));
    const scratchHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-joblife-pg-home-'));
    const suffix = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
    const graphDb = `cg-it-life-${suffix}`;
    const regDb = `reg-it-life-${suffix}`;
    const REPO = 'acme/lifecycle';

    fs.writeFileSync(
      path.join(dir, 'a.ts'),
      'export function alpha(): number {\n  return 1;\n}\n'
    );
    // Identity-only committed spannercg.json (machine-config-only model).
    fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId: REPO }));
    const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'pipe' });
    git('init', '-q');
    git('add', '-A');
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init');
    const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir }).toString().trim();

    const savedEnv: Record<string, string | undefined> = {};
    for (const k of ENV_KEYS_TO_ISOLATE) {
      savedEnv[k] = process.env[k];
      delete process.env[k];
    }

    const pins: Record<string, string> = {
      SPANNERCG_SPANNER_BACKEND: 'postgres',
      SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
      SPANNERCG_SPANNER_DATABASE: graphDb,
      SPANNERCG_REGISTRY_DATABASE: regDb,
      SPANNERCG_REGISTRY_REPO_ID: REPO,
      SPANNERCG_JOB_TTL_MS: '5000',
      GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-no-adc.json',
      XDG_CONFIG_HOME: scratchHome,
      APPDATA: scratchHome,
    };
    for (const [k, v] of Object.entries(pins)) {
      process.env[k] = v;
    }
    __clearAttachCachesForTests();

    const cg = await CodeGraph.init(dir, { index: false });
    let reg: RegistryStore | null = null;
    try {
      await cg.indexAll();
      const first = await cg.pushToSpanner();
      expect(first.filesPushed).toBe(1);
      // Fused push surfaces its registry stage (task #42).
      expect(first.registry).toBeTruthy();
      expect(first.registry!.filesPushed).toBe(1);

      reg = RegistryStore.open(pgRegistryCoords(regDb));
      const repoRow = await reg.getRepo(REPO);
      expect(repoRow).not.toBeNull();
      expect(repoRow!.head_sha).toBe(head);
      expect(repoRow!.active_job_id).toBeNull();
      expect(repoRow!.writer_epoch).toBe(1);

      const jobs = await reg.listRecentJobs(REPO, 10);
      expect(jobs).toHaveLength(1);
      expect(jobs[0]!.state).toBe('DONE');
      expect(jobs[0]!.kind).toBe('index');
      expect(jobs[0]!.epoch).toBe(1);
      expect(jobs[0]!.target_sha).toBe(head);
      expect(jobs[0]!.finished_at).not.toBeNull();

      // Verify full `job_events` stage transition audit trail for the initial job.
      const firstEvents = await reg.getJobEvents(REPO, jobs[0]!.job_id);
      expect(firstEvents.map((e) => [e.seq, e.from_state, e.to_state])).toEqual([
        [1, null, 'PENDING'],
        [2, 'PENDING', 'PUSH_GRAPH'],
        [3, 'PUSH_GRAPH', 'PUSH_REGISTRY'],
        [4, 'PUSH_REGISTRY', 'DONE'],
      ]);
      expect(firstEvents[3]!.detail).toBe(head);

      const receipts = await reg.getRegistryFiles(REPO);
      expect(receipts.size).toBe(1);
      expect(receipts.has('a.ts')).toBe(true);

      const gCheck = SpannerStore.open(pgGraphConfig(graphDb));
      try {
        expect(await gCheck.getMetadata(`writer_epoch:${REPO}`)).toBe('1');
      } finally {
        await gCheck.close();
      }

      // Convergent second run: another DONE job, zero files moved, registry reports no-op.
      const second = await cg.pushToSpanner();
      expect(second.filesPushed).toBe(0);
      expect(second.registry).toMatchObject({ filesPushed: 0, filesRemoved: 0 });

      const jobsAfterSecond = await reg.listRecentJobs(REPO, 10);
      expect(jobsAfterSecond).toHaveLength(2);
      expect(jobsAfterSecond[0]!.state).toBe('DONE');
      expect(jobsAfterSecond[0]!.epoch).toBe(2);
      const secondEvents = await reg.getJobEvents(REPO, jobsAfterSecond[0]!.job_id);
      expect(secondEvents.map((e) => e.to_state)).toEqual([
        'PENDING',
        'PUSH_GRAPH',
        'PUSH_REGISTRY',
        'DONE',
      ]);

      // Live-job exclusion (#36 case 3): hold a fresh claim, then attempt pushToSpanner.
      const ledger = new JobLedger(reg, 60_000);
      const blocker = await ledger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'sync',
        targetSha: head,
        artifactCarried: true,
      });
      expect(blocker.claimed).toBe(true);
      if (!blocker.claimed) throw new Error('expected blocker claim');

      let activeErr = '';
      try {
        await cg.pushToSpanner();
      } catch (err) {
        activeErr = err instanceof Error ? err.message : String(err);
      }
      expect(activeErr).toMatch(/already running/);
      if (pgEnv.appPassword) {
        expect(activeErr).not.toContain(pgEnv.appPassword);
      }

      // Release via fail() and verify FAILED forensics + job_events trail + clean convergence.
      expect(
        await ledger.fail(blocker.handle, {
          stage: 'PUSH_GRAPH',
          message: 'released by test',
        })
      ).toBe(true);

      const blockerEvents = await reg.getJobEvents(REPO, blocker.handle.jobId);
      expect(blockerEvents.map((e) => [e.from_state, e.to_state, e.detail])).toEqual([
        [null, 'PENDING', 'sync'],
        ['PENDING', 'FAILED', 'PUSH_GRAPH'],
      ]);
      const failedRow = (await reg.listRecentJobs(REPO, 10)).find(
        (j) => j.job_id === blocker.handle.jobId
      )!;
      expect(failedRow.state).toBe('FAILED');
      expect(failedRow.error_stage).toBe('PUSH_GRAPH');
      expect((await reg.getRepo(REPO))!.active_job_id).toBeNull();

      const third = await cg.pushToSpanner();
      expect(third.filesPushed).toBe(0);

      // F16 ancestry guard: amended HEAD is NOT a descendant of head_sha -> refuse.
      // Full rollback ritual (#58): registry purge AND graph schema drop, then fresh re-push.
      git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '--amend', '-m', 'rewritten');
      const rewrittenHead = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir })
        .toString()
        .trim();
      expect(rewrittenHead).not.toBe(head);
      await expect(cg.pushToSpanner()).rejects.toThrow(/not a descendant/);

      const plan = await planDropRepo(reg, REPO);
      await executeDropRepo({
        reg,
        openGraph: async (database) => SpannerStore.open(pgGraphConfig(database)),
        createGraph: async (database) => SpannerStore.create(pgGraphConfig(database)),
        plan,
        unbindRoot: null,
      });

      const cg2 = await CodeGraph.open(dir);
      try {
        const rolled = await cg2.pushToSpanner();
        expect(rolled.filesPushed).toBe(1);
        expect(rolled.registry).toMatchObject({ filesPushed: 1 });

        const rebuiltRepo = await reg.getRepo(REPO);
        expect(rebuiltRepo).not.toBeNull();
        expect(rebuiltRepo!.head_sha).toBe(rewrittenHead);
        expect(rebuiltRepo!.writer_epoch).toBe(1);
        expect(rebuiltRepo!.active_job_id).toBeNull();

        const rebuiltJobs = await reg.listRecentJobs(REPO, 10);
        expect(rebuiltJobs).toHaveLength(1);
        expect(rebuiltJobs[0]!.state).toBe('DONE');
        const rebuiltEvents = await reg.getJobEvents(REPO, rebuiltJobs[0]!.job_id);
        expect(rebuiltEvents.map((e) => e.to_state)).toEqual([
          'PENDING',
          'PUSH_GRAPH',
          'PUSH_REGISTRY',
          'DONE',
        ]);
      } finally {
        cg2.destroy();
      }
    } finally {
      for (const k of ENV_KEYS_TO_ISOLATE) {
        const prev = savedEnv[k];
        if (prev === undefined) delete process.env[k];
        else process.env[k] = prev;
      }
      __clearAttachCachesForTests();
      const cleanupReg = RegistryStore.open(pgRegistryCoords(regDb));
      await cleanupReg.dropDatabase().catch(() => undefined);
      await cleanupReg.close().catch(() => undefined);
      await reg?.close().catch(() => undefined);
      const cleanupGraph = SpannerStore.open(pgGraphConfig(graphDb));
      await cleanupGraph.dropDatabase().catch(() => undefined);
      await cleanupGraph.close().catch(() => undefined);
      cg.destroy();
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(scratchHome, { recursive: true, force: true });
    }
  }, 240_000);
});

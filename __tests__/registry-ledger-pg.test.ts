/**
 * PostgreSQL Parity Port of `__tests__/registry-ledger-omni.test.ts`
 * (`REQ-PAR-06`, `REQ-AWS-01..02`, `REQ-SEC-01..02`).
 *
 * Verifies `PostgresJobLedger` (delegated seamlessly via `JobLedger`) against
 * live PostgreSQL (`pgEnv.appUrl`):
 *   - Monotonic `writer_epoch` claim & racing `SELECT ... FOR UPDATE` exclusion;
 *   - Pre-generated `jobId` retry adoption (§4.1 step 2a);
 *   - Multi-chunk `persistPlannedFiles` & stage `transition` event timeline;
 *   - Server-clock (`clock_timestamp()`) lease expiry, `ABANDONED` takeover,
 *     and sequence-ordered `plannedHeal` recovery;
 *   - Predicated zombie self-fencing across all 6 write operations;
 *   - `fastForwardEpoch` over a stale graph fence;
 *   - Guarded `commitPoint` & `artifact_policy` (`optional` -> `required`) upgrade;
 *   - Credential-redacted `fail()` forensics & `HeartbeatRunner` liveness;
 *   - 90-day opportunistic GC of terminal `index_jobs` (cascading child rows)
 *     during `claim()`.
 */

import { it, expect, beforeAll } from 'vitest';
import { toPgRegistrySchema } from '../src/backends/postgres/pg-ident';
import { RegistryStore } from '../src/registry/registry-store';
import { JobLedger, HeartbeatRunner, newJobId } from '../src/registry/job-ledger';
import {
  createScopedPgPool,
  describePg,
  quoteTestSchema,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';

let pgEnv!: PgTestEnvironment;

beforeAll(async () => {
  pgEnv = await requirePg();
});

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describePg('job ledger against live PostgreSQL', () => {
  it('claim, exclusion, adoption, takeover+heal, fencing, fastForwardEpoch, commit point, artifact policy, and 90-day GC', async () => {
    const regSlug = `reg-ledger-${process.pid % 10000}`;
    const cfg = {
      backend: 'postgres' as const,
      instance: 'postgres',
      database: regSlug,
      postgresUrl: pgEnv.appUrl,
    };
    const store = await RegistryStore.create(cfg);
    const TTL = 2_500;
    const ledger = new JobLedger(store, TTL);
    const REPO = 'square/okhttp';

    try {
      // Unregistered repo throws clear actionable error matching upstream JobLedger
      await expect(
        ledger.claim({
          repoId: REPO,
          jobId: newJobId(),
          kind: 'index',
          targetSha: 'sha-0',
          artifactCarried: false,
        })
      ).rejects.toThrow(/is not registered \(ensureRepo first\)/);

      await store.ensureRepo(REPO, { graphDatabase: 'cg-okhttp' });

      // (a) First claim wins; concurrent racing claims serialize via FOR UPDATE so only 1 wins.
      const id1 = newJobId();
      const [c1, cRace] = await Promise.all([
        ledger.claim({
          repoId: REPO,
          jobId: id1,
          kind: 'index',
          targetSha: 'sha-1',
          artifactCarried: true,
        }),
        ledger.claim({
          repoId: REPO,
          jobId: newJobId(),
          kind: 'index',
          targetSha: 'sha-1',
          artifactCarried: true,
        }),
      ]);
      const winners = [c1, cRace].filter((c) => c.claimed);
      const losers = [c1, cRace].filter((c) => !c.claimed);
      expect(winners).toHaveLength(1);
      expect(losers).toEqual([{ claimed: false, reason: 'writer-active' }]);

      const activeClaim = winners[0]!;
      if (!activeClaim.claimed) throw new Error('unreachable');
      const fullH1 = activeClaim.handle;
      expect(fullH1.epoch).toBe(1);

      // (b) Second claimant with a DIFFERENT id is refused while fresh.
      const c2 = await ledger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'index',
        targetSha: 'sha-1',
        artifactCarried: true,
      });
      expect(c2).toEqual({ claimed: false, reason: 'writer-active' });

      // (c) Adoption: re-claiming with the SAME pre-generated id adopts own live claim (§4.1 2a).
      const c3 = await ledger.claim({
        repoId: REPO,
        jobId: fullH1.jobId,
        kind: 'index',
        targetSha: 'sha-1',
        artifactCarried: true,
      });
      expect(c3.claimed).toBe(true);
      if (c3.claimed) {
        expect(c3.adopted).toBe(true);
        expect(c3.handle.epoch).toBe(1);
      }

      // (d) Persist >2,000 planned files across 2 UNNEST chunks (including an unindexed >2,500-byte
      // file path that MUST round-trip lossless without silent byte truncation!), plus empty-plan no-op.
      expect(await ledger.persistPlannedFiles(fullH1, [])).toBe(true);
      const veryLongUnindexedPath = `packages/${'deep_module_'.repeat(230)}index.ts`;
      expect(Buffer.byteLength(veryLongUnindexedPath, 'utf8')).toBeGreaterThan(2_500);
      const bigPlan = [
        ...Array.from({ length: 2_149 }, (_, i) => `src/file_${String(i).padStart(4, '0')}.ts`),
        veryLongUnindexedPath,
      ];
      expect(await ledger.persistPlannedFiles(fullH1, bigPlan)).toBe(true);
      expect(await ledger.transition(fullH1, 'PENDING', 'PUSH_GRAPH', 'planned 2150')).toBe(true);

      // (d2) CRITICAL LOCK-COMPATIBILITY TEST (FOR NO KEY UPDATE vs FOR KEY SHARE):
      // Hold an uncommitted child `symbol_defs` INSERT transaction open (acquiring `FOR KEY SHARE`
      // on `repos(repo_id)`), and prove BOTH `ledger.heartbeat()` AND a rival `ledger.claim()`
      // return immediately without blocking on the open child FK insert!
      const lockCheckSchema = quoteTestSchema(toPgRegistrySchema(regSlug));
      const lockPool = createScopedPgPool(pgEnv.appUrl, { max: 2 });
      const fkClient = await lockPool.connect();
      try {
        await fkClient.query('BEGIN');
        await fkClient.query(
          `INSERT INTO ${lockCheckSchema}.symbol_defs (
             repo_id, file_path, symbol_hash, symbol_norm, symbol_full, node_id, kind
           )
           VALUES ($1, 'src/inflight.ts', $2::bytea, 'ts:ok:inflight', 'scip-ts inflight', 'fn:1', 'function')`,
          [REPO, Buffer.alloc(32, 0xab)]
        );

        const tLock0 = Date.now();
        expect(await ledger.heartbeat(fullH1)).toBe(true);
        const rivalDuringChildInsert = await ledger.claim({
          repoId: REPO,
          jobId: newJobId(),
          kind: 'sync',
          targetSha: 'sha-rival',
          artifactCarried: true,
        });
        expect(rivalDuringChildInsert).toEqual({ claimed: false, reason: 'writer-active' });
        expect(Date.now() - tLock0).toBeLessThan(2_000);
      } finally {
        await fkClient.query('ROLLBACK').catch(() => undefined);
        fkClient.release();
        await lockPool.end();
      }

      // (e) Heartbeat expires against PostgreSQL server clock -> successor takes over,
      // marks old job ABANDONED, and receives all 2,150 planned files in exact seq order.
      await sleep(TTL + 400);
      const id2 = newJobId();
      const c4 = await ledger.claim({
        repoId: REPO,
        jobId: id2,
        kind: 'index',
        targetSha: 'sha-2',
        artifactCarried: true,
      });
      expect(c4.claimed).toBe(true);
      if (!c4.claimed) throw new Error('expected takeover claim');
      const h2 = c4.handle;
      expect(h2.epoch).toBe(2);
      expect(c4.plannedHeal).toEqual(bigPlan);

      const abandonedEvents = await store.getJobEvents(REPO, fullH1.jobId);
      expect(abandonedEvents.map((e) => e.to_state)).toEqual([
        'PENDING',
        'PUSH_GRAPH',
        'ABANDONED',
      ]);

      // (f) The ZOMBIE self-fences: every predicated write bounces with `false`.
      expect(await ledger.heartbeat(fullH1)).toBe(false);
      expect(await ledger.persistPlannedFiles(fullH1, ['late.ts'])).toBe(false);
      expect(await ledger.fastForwardEpoch(fullH1, 10)).toBe(false);
      expect(await ledger.transition(fullH1, 'PUSH_GRAPH', 'PUSH_REGISTRY')).toBe(false);
      expect(await ledger.fail(fullH1, { stage: 'PUSH_GRAPH', message: 'zombie' })).toBe(false);
      expect(
        await ledger.commitPoint(fullH1, { targetSha: 'sha-1', artifactCarried: true })
      ).toBe(false);

      // (g) fastForwardEpoch advances active claim over a stale graph fence (and no-ops when <= current).
      expect(await ledger.fastForwardEpoch(h2, 2)).toBe(true);
      expect(await ledger.fastForwardEpoch(h2, 5)).toBe(true);
      expect(h2.epoch).toBe(5);
      expect((await store.getRepo(REPO))!.writer_epoch).toBe(5);

      // Successor walks state machine to guarded commitPoint; first artifact-carrying DONE
      // upgrades artifact_policy from 'optional' -> 'required'.
      expect(await ledger.transition(h2, 'PENDING', 'PUSH_GRAPH')).toBe(true);
      expect(await ledger.transition(h2, 'PUSH_GRAPH', 'PUSH_REGISTRY')).toBe(true);
      expect(
        await ledger.commitPoint(h2, { targetSha: 'sha-2', artifactCarried: true })
      ).toBe(true);

      const repoAfterDone = await store.getRepo(REPO);
      expect(repoAfterDone!.head_sha).toBe('sha-2');
      expect(repoAfterDone!.artifact_policy).toBe('required');
      expect(repoAfterDone!.active_job_id).toBeNull();

      // (h) Artifact policy now refuses artifact-less claims.
      const c5 = await ledger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'index',
        targetSha: 'sha-3',
        artifactCarried: false,
      });
      expect(c5).toEqual({ claimed: false, reason: 'artifact-required' });

      // (i) FAILED persists redacted forensics (scrubbing embedded Postgres credentials!)
      // and frees active_job_id immediately.
      const c6 = await ledger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'sync',
        targetSha: 'sha-3',
        artifactCarried: true,
      });
      expect(c6.claimed).toBe(true);
      if (!c6.claimed) throw new Error('expected c6');
      const h3 = c6.handle;
      expect(
        await ledger.fail(h3, {
          stage: 'PUSH_GRAPH',
          message: 'boom at postgresql://cg_app:super_secret_pw@127.0.0.1:5432/spannercg',
          logUri: 'file:///tmp/x.log',
        })
      ).toBe(true);

      const recentJobs = await store.listRecentJobs(REPO, 5);
      const failedJob = recentJobs.find((j) => j.job_id === h3.jobId)!;
      expect(failedJob.state).toBe('FAILED');
      expect(failedJob.error_stage).toBe('PUSH_GRAPH');
      expect(failedJob.error_message).toContain('boom');
      expect(failedJob.error_message).not.toContain('super_secret_pw');

      // (j) HeartbeatRunner keeps a live job fresh across intervals, and assertLive() trips once taken over.
      const c7 = await ledger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'sync',
        targetSha: 'sha-4',
        artifactCarried: true,
      });
      expect(c7.claimed).toBe(true);
      if (!c7.claimed) throw new Error('expected c7');
      const h4 = c7.handle;
      const runner = new HeartbeatRunner(ledger, h4);
      runner.start();
      await sleep(1_200);
      const c8 = await ledger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'sync',
        targetSha: 'sha-4',
        artifactCarried: true,
      });
      expect(c8).toEqual({ claimed: false, reason: 'writer-active' });
      expect(() => runner.assertLive()).not.toThrow();
      runner.stop();
      expect(await ledger.fail(h4, { stage: 'PUSH_GRAPH', message: 'cleanup' })).toBe(true);

      // (k) 90-day opportunistic GC in claim(): backdate abandoned job `fullH1` to 91 days ago
      // and `h2` (DONE) to 89 days ago; next claim MUST purge `fullH1` (+ cascaded events/plans)
      // while retaining 89-day `h2`!
      const qSchema = quoteTestSchema(toPgRegistrySchema(regSlug));
      const directPool = createScopedPgPool(pgEnv.appUrl, { max: 1 });
      try {
        await directPool.query(
          `UPDATE ${qSchema}.index_jobs
           SET created_at = clock_timestamp() - INTERVAL '91 days'
           WHERE repo_id = $1 AND job_id = $2`,
          [REPO, fullH1.jobId]
        );
        await directPool.query(
          `UPDATE ${qSchema}.index_jobs
           SET created_at = clock_timestamp() - INTERVAL '89 days'
           WHERE repo_id = $1 AND job_id = $2`,
          [REPO, h2.jobId]
        );
      } finally {
        await directPool.end();
      }

      const cGc = await ledger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'sync',
        targetSha: 'sha-5',
        artifactCarried: true,
      });
      expect(cGc.claimed).toBe(true);
      if (cGc.claimed) {
        await ledger.fail(cGc.handle, { stage: 'PENDING', message: 'done' });
      }

      const postGcJobs = await store.listRecentJobs(REPO, 20);
      const postGcIds = new Set(postGcJobs.map((j) => j.job_id));
      expect(postGcIds.has(fullH1.jobId)).toBe(false);
      expect(postGcIds.has(h2.jobId)).toBe(true);
      expect(await store.getJobEvents(REPO, fullH1.jobId)).toEqual([]);

      // (l) Reusing a completed/terminal jobId (`h2.jobId`) MUST reject with ALREADY_EXISTS
      // (`.code === 6, .grpcCode === 6, .sqlState === '23505'`) and preserve `h2`'s audit trail intact!
      const h2EventsBefore = await store.getJobEvents(REPO, h2.jobId);
      expect(h2EventsBefore.length).toBeGreaterThanOrEqual(4);
      await expect(
        ledger.claim({
          repoId: REPO,
          jobId: h2.jobId,
          kind: 'sync',
          targetSha: 'sha-dup',
          artifactCarried: true,
        })
      ).rejects.toMatchObject({
        code: 6,
        grpcCode: 6,
        sqlState: '23505',
      });
      expect(await store.getJobEvents(REPO, h2.jobId)).toEqual(h2EventsBefore);

      // (m) Explicit sub-second `ttlMs` (`150ms`) passes through unclamped (`handle.ttlMs === 150`)
      // and allows fast stale takeover after `220ms`!
      const fastLedger = new JobLedger(store, 150);
      const cFast1 = await fastLedger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'sync',
        targetSha: 'sha-fast-1',
        artifactCarried: true,
      });
      expect(cFast1.claimed).toBe(true);
      if (!cFast1.claimed) throw new Error('expected cFast1');
      expect(cFast1.handle.ttlMs).toBe(150);
      await sleep(230);
      const cFast2 = await fastLedger.claim({
        repoId: REPO,
        jobId: newJobId(),
        kind: 'sync',
        targetSha: 'sha-fast-2',
        artifactCarried: true,
      });
      expect(cFast2.claimed).toBe(true);
      if (cFast2.claimed) {
        await fastLedger.fail(cFast2.handle, { stage: 'PENDING', message: 'fast-done' });
      }
    } finally {
      await store.dropDatabase().catch(() => undefined);
      await store.close().catch(() => undefined);
    }
  }, 120_000);
});

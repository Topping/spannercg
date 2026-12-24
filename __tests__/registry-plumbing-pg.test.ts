/**
 * PostgreSQL Parity Port of `__tests__/registry-plumbing-omni.test.ts` +
 * `RegistryStore` Catalog Plumbing (`REQ-PAR-01`, `REQ-PAR-05..06`, `REQ-AWS-01..02`).
 *
 * Runs against live PostgreSQL using the least-privilege non-superuser,
 * non-CREATEDB `appUrl` role provisioned by `__tests__/helpers/pg-test-env.ts`.
 */

import { it, expect, beforeAll } from 'vitest';
import { SpannerStore } from '../src/db/spanner-store';
import { getActivePostgresPoolCount } from '../src/backends/postgres/pg-pool';
import { RegistryStore } from '../src/registry/registry-store';
import { JobLedger, newJobId } from '../src/registry/job-ledger';
import { describePg, requirePg, type PgTestEnvironment } from './helpers/pg-test-env';

let pgEnv!: PgTestEnvironment;

beforeAll(async () => {
  pgEnv = await requirePg();
});

describePg('registry plumbing: CAS, guarded stamp & catalog lifecycle (PostgreSQL)', () => {
  it('fence CAS and guarded stamp enforce epoch semantics under concurrent races', async () => {
    const schema = `cg-it-plumb-${process.pid % 10000}`;
    const store = await SpannerStore.create({
      backend: 'postgres',
      instance: 'postgres',
      database: schema,
      postgresUrl: pgEnv.appUrl,
    });
    const FENCE = 'writer_epoch:square/okhttp';

    try {
      // Absent key: claim-time CAS to epoch 1 succeeds (serialized via pg_advisory_xact_lock).
      expect(
        await store.casMetadata(FENCE, '1', (cur) => cur === null || Number(cur) < 1)
      ).toBe(true);
      expect(await store.getMetadata(FENCE)).toBe('1');

      // Monotonic advance 1 -> 2 succeeds; zombie re-CAS to 2 fails.
      expect(await store.casMetadata(FENCE, '2', (cur) => Number(cur) < 2)).toBe(true);
      expect(await store.casMetadata(FENCE, '2', (cur) => Number(cur) < 2)).toBe(false);
      expect(await store.getMetadata(FENCE)).toBe('2');

      // Racing CAS calls serialize: exactly one of four concurrent epoch-3 claimants wins.
      const races = await Promise.all([
        store.casMetadata(FENCE, '3', (cur) => Number(cur) < 3),
        store.casMetadata(FENCE, '3', (cur) => Number(cur) < 3),
        store.casMetadata(FENCE, '3', (cur) => Number(cur) < 3),
        store.casMetadata(FENCE, '3', (cur) => Number(cur) < 3),
      ]);
      expect(races.filter(Boolean)).toHaveLength(1);
      expect(await store.getMetadata(FENCE)).toBe('3');

      // Guarded stamp under CURRENT epoch lands atomically.
      const ok = await store.stampMetadataAtomic(
        { indexed_commit_sha: 'f3a91c07', agg_graph_stats: '{"nodes":1}' },
        { key: FENCE, expect: (cur) => cur === '3' }
      );
      expect(ok).toBe(true);
      expect(await store.getMetadata('indexed_commit_sha')).toBe('f3a91c07');

      // Finishing ZOMBIE (thinks epoch is 2) writes NOTHING.
      const zombie = await store.stampMetadataAtomic(
        { indexed_commit_sha: 'deadbeef', agg_graph_stats: '{"nodes":999}' },
        { key: FENCE, expect: (cur) => cur === '2' }
      );
      expect(zombie).toBe(false);
      expect(await store.getMetadata('indexed_commit_sha')).toBe('f3a91c07');
      expect(await store.getMetadata('agg_graph_stats')).toBe('{"nodes":1}');

      // Unguarded atomic stamp works cleanly.
      expect(await store.stampMetadataAtomic({ indexed_at: '123' })).toBe(true);
      expect(await store.getMetadata('indexed_at')).toBe('123');
    } finally {
      await store.dropDatabase().catch(() => undefined);
      await store.close().catch(() => undefined);
    }
  }, 120_000);

  it('ensureRepo, listRepos, getRepo, countRepoData, concurrent openOrCreate, and bottom-up purgeRepo isolate neighbor repos', async () => {
    const regSlug = `reg-plumb-${process.pid % 10000}`;
    const regCoords = {
      backend: 'postgres' as const,
      instance: 'postgres',
      database: regSlug,
      postgresUrl: pgEnv.appUrl,
    };

    // Concurrent `openOrCreate` calls serialize DDL cleanly via `pg_advisory_xact_lock`
    // and share one process-wide `pg.Pool`.
    const [reg, regDup] = await Promise.all([
      RegistryStore.openOrCreate(regCoords),
      RegistryStore.openOrCreate(regCoords),
    ]);
    await regDup.close();

    // Subsequent `openOrCreate` on an existing catalog takes the zero-DDL fast path.
    const regReopen = await RegistryStore.openOrCreate(regCoords);
    await regReopen.close();
    expect(getActivePostgresPoolCount()).toBeGreaterThanOrEqual(1);

    try {
      await reg.ensureRepo('acme/payments', {
        graphDatabase: 'cg-acme-payments',
        gitRemote: 'https://github.com/acme/payments.git',
        defaultBranch: 'main',
      });
      await reg.ensureRepo('acme/billing', {
        graphDatabase: 'cg-acme-billing',
      });

      const initialRepo = await reg.getRepo('acme/payments');
      expect(initialRepo).not.toBeNull();
      expect(initialRepo!.graph_database).toBe('cg-acme-payments');
      expect(initialRepo!.git_remote).toBe('https://github.com/acme/payments.git');
      expect(initialRepo!.default_branch).toBe('main');
      expect(initialRepo!.writer_epoch).toBe(0);
      expect(initialRepo!.artifact_policy).toBe('optional');
      expect(initialRepo!.active_job_id).toBeNull();
      expect(Number.isFinite(Date.parse(initialRepo!.updated_at))).toBe(true);
      expect(await reg.getRepo('acme/missing')).toBeNull();
      expect(await reg.getRepoHeadSha('acme/payments')).toBeNull();

      // Advance coordination state via JobLedger, then re-run ensureRepo:
      // ensureRepo MUST NEVER clobber writer_epoch, head_sha, artifact_policy, or active_job_id!
      const ledger = new JobLedger(reg);
      const claim = await ledger.claim({
        repoId: 'acme/payments',
        jobId: newJobId(),
        kind: 'index',
        targetSha: '1122334455667788',
        artifactCarried: true,
      });
      expect(claim.claimed).toBe(true);
      if (!claim.claimed) throw new Error('expected claim');
      await ledger.transition(claim.handle, 'PENDING', 'PUSH_GRAPH');
      await ledger.transition(claim.handle, 'PUSH_GRAPH', 'PUSH_REGISTRY');
      await ledger.commitPoint(claim.handle, {
        targetSha: '1122334455667788',
        artifactCarried: true,
      });

      await reg.ensureRepo('acme/payments', {
        graphDatabase: 'cg-acme-payments-v2',
        gitRemote: 'https://github.com/acme/SHOULD-NOT-OVERWRITE.git',
        defaultBranch: 'should-not-overwrite',
      });

      const afterEnsure = await reg.getRepo('acme/payments');
      expect(afterEnsure!.graph_database).toBe('cg-acme-payments-v2');
      expect(afterEnsure!.git_remote).toBe('https://github.com/acme/payments.git');
      expect(afterEnsure!.default_branch).toBe('main');
      expect(afterEnsure!.writer_epoch).toBe(1);
      expect(afterEnsure!.head_sha).toBe('1122334455667788');
      expect(afterEnsure!.artifact_policy).toBe('required');
      expect(await reg.getRepoHeadSha('acme/payments')).toBe('1122334455667788');

      // Re-ensureRepo on a repo registered with null git_remote/default_branch ALSO updates
      // ONLY graph_database & updated_at (exact parity with upstream RegistryStore.ensureRepo)!
      await reg.ensureRepo('acme/billing', {
        graphDatabase: 'cg-acme-billing-v2',
        gitRemote: 'https://github.com/acme/billing.git',
        defaultBranch: 'develop',
      });
      const billingAfterEnsure = await reg.getRepo('acme/billing');
      expect(billingAfterEnsure!.graph_database).toBe('cg-acme-billing-v2');
      expect(billingAfterEnsure!.git_remote).toBeNull();
      expect(billingAfterEnsure!.default_branch).toBeNull();

      // listRepos orders newest updated_at first (billing was just touched after payments)
      const listed = await reg.listRepos();
      expect(listed.map((r) => r.repo_id)).toEqual(['acme/billing', 'acme/payments']);

      // Seed symbol rows in both repos and verify countRepoData + purgeRepo isolation
      const mkHash = (label: string) => Buffer.from(label.padEnd(32, '0').slice(0, 32), 'utf8');
      await reg.pushFileBundles(
        'acme/payments',
        [
          {
            path: 'src/pay.ts',
            fingerprint: 'fp-pay-1',
            defs: [
              {
                symbolHash: mkHash('pay-def'),
                symbolNorm: 'ts:acme/payments:charge',
                symbolFull: 'scip-typescript npm acme/payments 1.0 src/`pay.ts`/charge().',
                nodeId: 'function:11111111111111111111111111111111',
                kind: 'function',
              },
            ],
            refs: [
              {
                symbolHash: mkHash('shared-ref'),
                symbolNorm: 'ts:acme/shared:money',
                symbolFull: 'scip-typescript npm acme/shared 1.0 src/`money.ts`/money().',
                edgeKind: 'calls',
                nodeId: 'function:11111111111111111111111111111111',
                occCount: 3,
                firstLine: 10,
              },
            ],
          },
        ],
        [],
        { defKeys: new Map(), refKeys: new Map() }
      );
      await reg.pushFileBundles(
        'acme/billing',
        [
          {
            path: 'src/z_last.ts',
            fingerprint: 'fp-bill-z',
            defs: [],
            refs: [],
          },
          {
            path: 'src/bill.ts',
            fingerprint: 'fp-bill-1',
            defs: [
              {
                symbolHash: mkHash('bill-def'),
                symbolNorm: 'ts:acme/billing:invoice',
                symbolFull: 'scip-typescript npm acme/billing 1.0 src/`bill.ts`/invoice().',
                nodeId: 'function:22222222222222222222222222222222',
                kind: 'function',
              },
            ],
            refs: [],
          },
          {
            path: 'src/A_upper.ts',
            fingerprint: 'fp-bill-A',
            defs: [],
            refs: [],
          },
        ],
        [],
        { defKeys: new Map(), refKeys: new Map() }
      );

      // getRegistryFiles returns paths in deterministic COLLATE "C" ascending order
      expect([...(await reg.getRegistryFiles('acme/billing')).keys()]).toEqual([
        'src/A_upper.ts',
        'src/bill.ts',
        'src/z_last.ts',
      ]);

      expect(await reg.countRepoData('acme/payments')).toEqual({
        files: 1,
        defs: 1,
        refs: 1,
        jobs: 1,
      });

      const progressSteps: Array<[string, number]> = [];
      const purged = await reg.purgeRepo('acme/payments', (table, n) => {
        progressSteps.push([table, n]);
      });
      expect(purged).toEqual({ refs: 1, defs: 1, files: 1, jobs: 1 });
      expect(progressSteps).toEqual([
        ['symbol_refs', 1],
        ['symbol_defs', 1],
        ['registry_files', 1],
        ['index_jobs', 1],
      ]);

      expect(await reg.getRepo('acme/payments')).toBeNull();
      expect(await reg.countRepoData('acme/payments')).toEqual({
        files: 0,
        defs: 0,
        refs: 0,
        jobs: 0,
      });
      expect(await reg.getJobEvents('acme/payments', claim.handle.jobId)).toEqual([]);

      // Neighbor repo acme/billing remains 100% intact!
      expect(await reg.getRepo('acme/billing')).not.toBeNull();
      expect(await reg.countRepoData('acme/billing')).toEqual({
        files: 3,
        defs: 1,
        refs: 0,
        jobs: 0,
      });
    } finally {
      await reg.dropDatabase().catch(() => undefined);
      await reg.close().catch(() => undefined);
    }
  }, 120_000);
});

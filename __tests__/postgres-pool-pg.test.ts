/**
 * Real-PostgreSQL Integration Suite for Phase 1A Foundation (`__tests__/postgres-pool-pg.test.ts`).
 *
 * Executes against a live PostgreSQL 18/19 server (ephemeral `$TMPDIR` `pg_ctl`
 * or CI service container) with `egress-guard.cjs` preloaded in-process:
 *   1. Pool-scoped `OID 20` (`BIGINT` / `COUNT(*)`) -> JS `number` parsing with
 *      zero mutation of global `pg.types` (`REQ-PAR-04`).
 *   2. Process-wide shared singleton `pg.Pool` reuse across repositories and
 *      clean teardown (`REQ-PAR-01`).
 *   3. `withPgTransaction` atomic commit & rollback with zero leaked clients
 *      and zero session `search_path` mutation (`REQ-AWS-02`).
 *   4. Least-privilege non-superuser `appUrl` execution of `schema.graph.pg.sql`
 *      and `schema.registry.pg.sql` (including >2,704-byte `qualified_name`,
 *      generated `search_tsv` `tsvector` + `GIN` ranking, `ON DELETE CASCADE`,
 *      dangling `edges.target` tolerance, and receipt-last registry writes)
 *      (`REQ-AWS-01`, `REQ-PAR-02`, `REQ-PAR-05`).
 *   5. `SPANNERCG_POSTGRES_PASSWORD_CMD` dynamic password callback with TTL
 *      caching and automatic `28P01` cache invalidation + transparent retry on
 *      live `ALTER ROLE ... WITH PASSWORD` rotation (`REQ-AWS-03`, `REQ-SEC-02`).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { types as pgGlobalTypes } from 'pg';
import { describePg, requirePg, type PgTestEnvironment } from './helpers/pg-test-env';
import {
  clampIndexedString,
  quotePgSchema,
  renderPostgresGraphDdl,
  renderPostgresRegistryDdl,
  stripNullBytes,
  stripPostgresUrlCredentials,
  toPgRegistrySchema,
} from '../src/backends/postgres/pg-ident';
import {
  closeAllPostgresPools,
  createPostgresPool,
  getActivePostgresPoolCount,
  getSharedPostgresPool,
  withPgTransaction,
} from '../src/backends/postgres/pg-pool';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

describePg('Phase 1A PostgreSQL pool, DDL assets, transactions & live IAM token rotation', () => {
  let pgEnv: PgTestEnvironment;
  const runSuffix = `${process.pid % 100000}-${Date.now() % 100000}`;
  const graphSchema = `cg-p1a-graph-${runSuffix}`;
  const regDbSlug = `cg-p1a-reg-${runSuffix}`;

  beforeAll(async () => {
    pgEnv = await requirePg();
  });

  afterAll(async () => {
    const pool = createPostgresPool(pgEnv.appUrl, { max: 2 });
    try {
      await pool.query(`DROP SCHEMA IF EXISTS ${quotePgSchema(graphSchema)} CASCADE`);
      await pool.query(`DROP SCHEMA IF EXISTS ${quotePgSchema(toPgRegistrySchema(regDbSlug))} CASCADE`);
    } finally {
      await pool.end().catch(() => undefined);
      await closeAllPostgresPools();
    }
  });

  it('reuses shared singleton pg.Pool, parses BIGINT (OID 20) as JS number without mutating global pg.types, and commits/rolls back transactions cleanly', async () => {
    const globalInt8Before = pgGlobalTypes.getTypeParser(20, 'text');
    await closeAllPostgresPools();

    const poolA = getSharedPostgresPool(pgEnv.appUrl);
    const poolB = getSharedPostgresPool(pgEnv.appUrl);
    expect(poolA).toBe(poolB);
    expect(getActivePostgresPoolCount()).toBe(1);

    // Global pg.types OID 20 parser must remain untouched ('string')
    expect(pgGlobalTypes.getTypeParser(20, 'text')).toBe(globalInt8Before);
    expect(pgGlobalTypes.getTypeParser(20, 'text')('12345')).toBe('12345');

    // Pool-scoped OID 20 returns JS number for BIGINT literals and COUNT(*)
    const numRes = await poolA.query<{ big: number; cnt: number }>(
      'SELECT 9876543210::bigint AS big, COUNT(*) AS cnt FROM (VALUES (1), (2), (3)) AS t(x)'
    );
    expect(typeof numRes.rows[0]?.big).toBe('number');
    expect(numRes.rows[0]?.big).toBe(9876543210);
    expect(typeof numRes.rows[0]?.cnt).toBe('number');
    expect(numRes.rows[0]?.cnt).toBe(3);

    // Callback query wrapper also preserves results & redacts errors
    const cbRes = await new Promise<{ ok: number }>((resolve, reject) => {
      poolA.query('SELECT 7::bigint AS ok', (err: Error | null, res?: { rows: Array<{ ok: number }> }) => {
        if (err) reject(err);
        else resolve(res!.rows[0]!);
      });
    });
    expect(cbRes.ok).toBe(7);

    // Capture baseline search_path before DDL & transactions
    const spBefore = await poolA.query<{ search_path: string }>('SHOW search_path');

    const qGraph = quotePgSchema(graphSchema);
    for (const stmt of renderPostgresGraphDdl(graphSchema)) {
      await poolA.query(stmt);
    }

    // Re-applying DDL is 100% idempotent (IF NOT EXISTS)
    for (const stmt of renderPostgresGraphDdl(graphSchema)) {
      await poolA.query(stmt);
    }

    // Commit path via withPgTransaction
    await withPgTransaction(poolA, async (client) => {
      await client.query(
        `INSERT INTO ${qGraph}.project_metadata (key, value, updated_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`,
        ['schema_version', '1', 1700000000000]
      );
    });

    // Rollback path via withPgTransaction (must revert partial insert and release client)
    await expect(
      withPgTransaction(poolA, async (client) => {
        await client.query(
          `INSERT INTO ${qGraph}.project_metadata (key, value, updated_at) VALUES ($1, $2, $3)`,
          ['rolled_back_key', 'transient', 1700000000001]
        );
        throw new Error(`simulated crash on ${pgEnv.appUrl}`);
      })
    ).rejects.toSatisfy((err: Error) => {
      // Thrown error must scrub pgEnv.appPassword!
      return (
        err.message.includes('simulated crash') &&
        (!pgEnv.appPassword || !err.message.includes(pgEnv.appPassword))
      );
    });

    const metaRes = await poolA.query<{ key: string; value: string; updated_at: number }>(
      `SELECT key, value, updated_at FROM ${qGraph}.project_metadata ORDER BY key`
    );
    expect(metaRes.rows).toEqual([
      { key: 'schema_version', value: '1', updated_at: 1700000000000 },
    ]);
    expect(poolA.waitingCount).toBe(0);

    // Zero session search_path mutation (PgBouncer / AWS RDS Proxy safe)
    const spAfter = await poolA.query<{ search_path: string }>('SHOW search_path');
    expect(spAfter.rows[0]?.search_path).toBe(spBefore.rows[0]?.search_path);
  });

  it('executes full graph & registry DDL under least-privilege non-superuser appUrl and verifies cascades, >2,704B qualified_name, and tsvector GIN search', async () => {
    const pool = getSharedPostgresPool(pgEnv.appUrl);

    if (pgEnv.appUrl !== pgEnv.adminUrl) {
      const roleCheck = await pool.query<{ usesuper: boolean; usecreatedb: boolean }>(
        'SELECT usesuper, usecreatedb FROM pg_user WHERE usename = current_user'
      );
      expect(roleCheck.rows[0]).toEqual({ usesuper: false, usecreatedb: false });
    }

    // Verify compiled dist/ assets match src/ DDL assets when dist/ is built
    const distGraphSql = path.resolve(__dirname, '..', 'dist', 'backends', 'postgres', 'schema.graph.pg.sql');
    const srcGraphSql = path.resolve(__dirname, '..', 'src', 'backends', 'postgres', 'schema.graph.pg.sql');
    if (fs.existsSync(distGraphSql)) {
      expect(fs.readFileSync(distGraphSql, 'utf8')).toBe(fs.readFileSync(srcGraphSql, 'utf8'));
    }

    const qGraph = quotePgSchema(graphSchema);
    const regSchema = toPgRegistrySchema(regDbSlug);
    const qReg = quotePgSchema(regSchema);

    for (const stmt of renderPostgresGraphDdl(graphSchema)) {
      await pool.query(stmt);
    }
    for (const stmt of renderPostgresRegistryDdl(regDbSlug)) {
      await pool.query(stmt);
    }

    // 1. Graph tables: files + file_contents ON DELETE CASCADE + >2,704B qualified_name + NUL stripping + edges without target FK + generated tsvector
    const longQName = `acme::payments::${' DeeplyNestedGeneratedNamespace'.repeat(115)}::chargeCustomerCard`;
    expect(Buffer.byteLength(longQName, 'utf8')).toBeGreaterThan(3500);
    const clampedQName = clampIndexedString(longQName, 4000);

    await pool.query(
      `INSERT INTO ${qGraph}.files (path, content_hash, language, size, modified_at, indexed_at, node_count)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (path) DO UPDATE SET content_hash = EXCLUDED.content_hash`,
      ['src/payments.ts', 'abc123hash', 'typescript', 512, 1700000000, 1700000005, 1]
    );
    await pool.query(
      `INSERT INTO ${qGraph}.file_contents (path, content, content_hash)
       VALUES ($1, $2, $3)
       ON CONFLICT (path) DO UPDATE SET content = EXCLUDED.content`,
      ['src/payments.ts', stripNullBytes('export function chargeCustomerCard() {}\0'), 'abc123hash']
    );

    await pool.query(
      `INSERT INTO ${qGraph}.nodes (
         id, kind, name, qualified_name, file_path, language,
         start_line, end_line, start_column, end_column,
         docstring, signature, is_exported, file_seq, updated_at
       ) VALUES (
         $1, $2, $3, $4, $5, $6,
         $7, $8, $9, $10,
         $11, $12, $13, $14, $15
       ) ON CONFLICT (id) DO UPDATE SET updated_at = EXCLUDED.updated_at`,
      [
        'node:charge:1',
        'function',
        'chargeCustomerCard',
        clampedQName,
        'src/payments.ts',
        'typescript',
        10,
        25,
        0,
        1,
        'Charges customer credit card via Stripe gateway',
        'chargeCustomerCard(amountCents: number): Promise<Receipt>',
        true,
        0,
        1700000005,
      ]
    );

    // Insert outgoing edge whose `target` ('node:external:unpushed') does NOT exist in `nodes` yet!
    await pool.query(
      `INSERT INTO ${qGraph}.edges (
         id, target, kind, line_key, col_key, line, col, provenance, source_file_path
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (id, target, kind, line_key, col_key) DO NOTHING`,
      [
        'node:charge:1',
        'node:external:unpushed',
        'calls',
        14,
        4,
        14,
        4,
        'scip',
        'src/payments.ts',
      ]
    );

    // Query >2,704-byte qualified_name using the expression index `left(qualified_name, 2000)`
    const qnHit = await pool.query<{ id: string; name_lower: string }>(
      `SELECT id, name_lower FROM ${qGraph}.nodes
       WHERE left(qualified_name, 2000) = left($1, 2000) AND qualified_name = $1`,
      [clampedQName]
    );
    expect(qnHit.rows).toEqual([{ id: 'node:charge:1', name_lower: 'chargecustomercard' }]);

    // Query generated `search_tsv` column via GIN index
    const ftsHit = await pool.query<{ id: string; rank: number }>(
      `SELECT id, ts_rank_cd('{0.05, 0.1, 0.25, 1.0}', search_tsv, to_tsquery('simple', 'stripe:*')) AS rank
       FROM ${qGraph}.nodes
       WHERE search_tsv @@ to_tsquery('simple', 'stripe:*')`
    );
    expect(ftsHit.rows.length).toBe(1);
    expect(ftsHit.rows[0]?.id).toBe('node:charge:1');
    expect(ftsHit.rows[0]?.rank).toBeGreaterThan(0);

    // Verify unresolved_refs generated `failed_tail` column
    await pool.query(
      `INSERT INTO ${qGraph}.unresolved_refs (
         ref_id, seq, from_node_id, reference_name, reference_kind,
         line, col, file_path, language, status, name_tail
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      ['00000000-0000-8000-8000-000000000001', 1, 'node:charge:1', 'stripe.charge', 'calls', 14, 4, 'src/payments.ts', 'typescript', 'failed', 'charge']
    );
    const urHit = await pool.query<{ failed_tail: string | null }>(
      `SELECT failed_tail FROM ${qGraph}.unresolved_refs WHERE status = 'failed' AND name_tail = $1`,
      ['charge']
    );
    expect(urHit.rows).toEqual([{ failed_tail: 'charge' }]);

    // Deleting `files` cascades to `file_contents`; deleting `nodes` cascades to `edges`
    await pool.query(`DELETE FROM ${qGraph}.files WHERE path = $1`, ['src/payments.ts']);
    const fcAfter = await pool.query<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM ${qGraph}.file_contents`);
    expect(fcAfter.rows[0]?.cnt).toBe(0);

    await pool.query(`DELETE FROM ${qGraph}.nodes WHERE id = $1`, ['node:charge:1']);
    const edgesAfter = await pool.query<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM ${qGraph}.edges`);
    expect(edgesAfter.rows[0]?.cnt).toBe(0);

    // 2. Registry tables: repos, receipt-last symbol_defs/symbol_refs before registry_files, index_jobs + cascades
    await pool.query(
      `INSERT INTO ${qReg}.repos (repo_id, graph_database, languages, writer_epoch)
       VALUES ($1, $2, $3, $4)`,
      ['acme/payments', graphSchema, ['typescript'], 1]
    );
    const symHash = createHash('sha256').update('scip-typescript npm acme 1.0 payments/charge().').digest();

    // Receipt-last: symbol_defs and symbol_refs insert BEFORE registry_files row exists!
    await pool.query(
      `INSERT INTO ${qReg}.symbol_defs (repo_id, file_path, symbol_hash, symbol_norm, symbol_full, node_id, kind)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      ['acme/payments', 'src/payments.ts', symHash, 'acme/payments/charge().', 'scip-typescript npm acme 1.0 payments/charge().', 'node:charge:1', 'function']
    );
    await pool.query(
      `INSERT INTO ${qReg}.symbol_refs (repo_id, file_path, symbol_hash, edge_kind, symbol_norm, node_id, occ_count, first_line)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      ['acme/payments', 'src/checkout.ts', symHash, 'calls', 'acme/payments/charge().', 'node:checkout:1', 2, 18]
    );
    await pool.query(
      `INSERT INTO ${qReg}.registry_files (repo_id, file_path, fingerprint) VALUES ($1, $2, $3)`,
      ['acme/payments', 'src/payments.ts', 'fp_1']
    );

    await pool.query(
      `INSERT INTO ${qReg}.index_jobs (repo_id, job_id, epoch, kind, target_sha, state, heartbeat_at)
       VALUES ($1, $2, $3, $4, $5, $6, now())`,
      ['acme/payments', 'job-1', 1, 'index', 'deadbeef', 'PENDING']
    );
    await pool.query(
      `INSERT INTO ${qReg}.job_planned_files (repo_id, job_id, seq, file_path) VALUES ($1, $2, $3, $4)`,
      ['acme/payments', 'job-1', 0, 'src/payments.ts']
    );
    await pool.query(
      `INSERT INTO ${qReg}.job_events (repo_id, job_id, seq, from_state, to_state, detail) VALUES ($1, $2, $3, $4, $5, $6)`,
      ['acme/payments', 'job-1', 1, null, 'PENDING', 'index']
    );

    // Deleting repo cascades across registry_files, symbol_defs, symbol_refs, index_jobs, job_planned_files, job_events
    await pool.query(`DELETE FROM ${qReg}.repos WHERE repo_id = $1`, ['acme/payments']);
    for (const tbl of ['registry_files', 'symbol_defs', 'symbol_refs', 'index_jobs', 'job_planned_files', 'job_events']) {
      const c = await pool.query<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM ${qReg}."${tbl}"`);
      expect(c.rows[0]?.cnt).toBe(0);
    }
  });

  it('supports SPANNERCG_POSTGRES_PASSWORD_CMD token caching and automatic 28P01 cache refresh on live ALTER ROLE ... PASSWORD rotation', async () => {
    const tokenDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-p1a-iam-'));
    const tokenFile = path.join(tokenDir, 'token');
    const countFile = path.join(tokenDir, 'invocations');
    const origPassword = pgEnv.appPassword;
    fs.writeFileSync(tokenFile, origPassword, { mode: 0o600 });
    fs.writeFileSync(countFile, '0', { mode: 0o600 });

    // Strip static password from URL so auth MUST come exclusively from SPANNERCG_POSTGRES_PASSWORD_CMD!
    const passwordlessUrl = stripPostgresUrlCredentials(pgEnv.appUrl);
    expect(passwordlessUrl).not.toContain(origPassword);

    const passwordCmd = `c=$(cat "${countFile}"); echo $((c + 1)) > "${countFile}"; cat "${tokenFile}"`;
    const pool = createPostgresPool(passwordlessUrl, {
      max: 3,
      passwordCommand: passwordCmd,
      passwordCacheTtlMs: 300_000, // 5-min TTL so expiry does NOT happen by clock during this test
    });

    let c1: Awaited<ReturnType<typeof pool.connect>> | null = null;
    let c2: Awaited<ReturnType<typeof pool.connect>> | null = null;

    try {
      // 1. Open two concurrent connections -> command runs ONCE due to single-flight + 5-min TTL cache
      [c1, c2] = await Promise.all([pool.connect(), pool.connect()]);
      const r1 = await c1.query<{ v: number }>('SELECT 11::bigint AS v');
      const r2 = await c2.query<{ v: number }>('SELECT 22::bigint AS v');
      expect(r1.rows[0]?.v).toBe(11);
      expect(r2.rows[0]?.v).toBe(22);
      expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(1);

      if (pgEnv.appUrl !== pgEnv.adminUrl) {
        // 2. Rotate password live on PostgreSQL while c1 & c2 are held open, and update tokenFile.
        //    Pool still holds cached `origPassword` (TTL = 5 min), so opening a 3rd physical
        //    connection hits `28P01` on attempt 1, automatically invalidates the cache, re-runs
        //    `passwordCmd`, authenticates with `rotatedPass`, and succeeds transparently!
        const rotatedPass = `rds_iam_rotated_${Date.now()}`;
        await pgEnv.rotateAppPassword(rotatedPass);
        fs.writeFileSync(tokenFile, rotatedPass, { mode: 0o600 });

        const c3 = await pool.connect();
        try {
          const r3 = await c3.query<{ v: number }>('SELECT 33::bigint AS v');
          expect(r3.rows[0]?.v).toBe(33);
        } finally {
          // Destroy c3 on release so we can also test `pool.query(...)` callback-connect 28P01 retry!
          c3.release(true);
        }
        expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(2);

        // 3. Rotate a second time and test `pool.query(...)` (which exercises callback-mode `pool.connect(cb)`)!
        const rotatedPass2 = `rds_iam_rotated2_${Date.now()}`;
        await pgEnv.rotateAppPassword(rotatedPass2);
        fs.writeFileSync(tokenFile, rotatedPass2, { mode: 0o600 });

        const qRes = await pool.query<{ v: number }>('SELECT 44::bigint AS v');
        expect(qRes.rows[0]?.v).toBe(44);
        expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(3);

        // Evict the idle client created by `pool.query` above so the next query must authenticate anew.
        const idleClient = await pool.connect();
        idleClient.release(true);

        // 4. Rotate server password to v3 while tokenFile holds an invalid token:
        //    Attempt 1 (cached rotatedPass2) -> 28P01 -> cache invalidated ->
        //    Attempt 2 (reads wrongToken) -> 28P01 -> throws redacted 28P01 error!
        await pgEnv.rotateAppPassword(`rds_iam_rotated3_${Date.now()}`);
        const wrongToken = 'definitely_wrong_iam_token_secret';
        fs.writeFileSync(tokenFile, wrongToken, { mode: 0o600 });
        await expect(pool.query('SELECT 55')).rejects.toSatisfy((err: Error & { code?: string }) => {
          return err.code === '28P01' && !err.message.includes(wrongToken);
        });
        expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(4);
      }
    } finally {
      if (c1) c1.release(true);
      if (c2) c2.release(true);
      await pool.end().catch(() => undefined);
      if (pgEnv.appUrl !== pgEnv.adminUrl) {
        await pgEnv.rotateAppPassword(origPassword);
      }
      fs.rmSync(tokenDir, { recursive: true, force: true });
    }
  });
});

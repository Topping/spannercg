/**
 * Real-PostgreSQL Integration Suite for Phase 1A Foundation (`__tests__/postgres-pool-pg.test.ts`).
 *
 * Executes against a live PostgreSQL 18/19 server (ephemeral `$TMPDIR` `pg_ctl`
 * or CI service container) with `egress-guard.cjs` preloaded in-process:
 *   1. Pool-scoped `OID 20` (`BIGINT` / `COUNT(*)`) -> JS `number` parsing with
 *      zero mutation of global `pg.types` (`REQ-PAR-04`).
 *   2. Process-wide shared singleton `pg.Pool` reuse across repositories and
 *      clean teardown (`REQ-PAR-01`).
 *   3. `withPgTransaction` atomic commit, rollback (`pool.idleCount === pool.totalCount`,
 *      `pool.waitingCount === 0`), silent `COMMIT -> ROLLBACK` abort detection, and
 *      zero session `search_path` mutation (`REQ-AWS-02`).
 *   4. Least-privilege non-superuser `appUrl` execution of `schema.graph.pg.sql`
 *      and `schema.registry.pg.sql`, `pg_attribute` `COLLATE "C"` verification +
 *      canonical byte sort (`'type:' < 'type_alias:'`), incompressible 4,000B ASCII
 *      + multi-byte CJK `qualified_name` B-tree indexing, >1.5MB `docstring` bounded
 *      `tsvector` + `GIN` ranking, `ON DELETE CASCADE`, dangling `edges.target`
 *      tolerance, and receipt-last registry writes (`REQ-AWS-01`, `REQ-PAR-02..05`).
 *   5. Live `sslmode=prefer` (TLS -> plaintext fallback) and `sslmode=allow`
 *      negotiation, `SPANNERCG_POSTGRES_PASSWORD_CMD` TTL caching + live
 *      `ALTER ROLE ... WITH PASSWORD` rotation, and zero-GCP-egress fail-closed
 *      guards (`REQ-AWS-03`, `REQ-SEC-02..03`).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { createHash, randomBytes } from 'node:crypto';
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
  closePostgresPool,
  createPostgresPool,
  getActivePostgresPoolCount,
  getSharedPostgresPool,
  withPgTransaction,
} from '../src/backends/postgres/pg-pool';
import { preflightSpanner } from '../src/db/spanner-preflight';
import { SpannerStore } from '../src/db/spanner-store';
import { RegistryStore } from '../src/registry/registry-store';
import { probeRegistry } from '../src/setup/engineer';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

describePg('Phase 1A PostgreSQL pool, DDL assets, COLLATE "C", TLS fallback & live IAM token rotation', () => {
  let pgEnv: PgTestEnvironment;
  const runSuffix = `${process.pid % 100000}-${Date.now() % 100000}`;
  const graphSchema = `cg-p1a-graph-${runSuffix}`;
  const regDbSlug = `cg-p1a-reg-${runSuffix}`;

  beforeAll(async () => {
    pgEnv = await requirePg();
    if (pgEnv.mode === 'ephemeral') {
      expect(pgEnv.canManageRoles).toBe(true);
      expect(pgEnv.appUrl).not.toBe(pgEnv.adminUrl);
    }
  });

  afterAll(async () => {
    if (!pgEnv) return;
    const pool = createPostgresPool(pgEnv.appUrl, { max: 2 });
    try {
      await pool.query(`DROP SCHEMA IF EXISTS ${quotePgSchema(graphSchema)} CASCADE`);
      await pool.query(`DROP SCHEMA IF EXISTS ${quotePgSchema(toPgRegistrySchema(regDbSlug))} CASCADE`);
    } finally {
      await pool.end().catch(() => undefined);
      await pgEnv.stop();
    }
  });

  it('reuses shared singleton pg.Pool, parses BIGINT (OID 20) as JS number, detects aborted COMMIT->ROLLBACK, and releases clients cleanly on rollback', async () => {
    const globalInt8Before = pgGlobalTypes.getTypeParser(20, 'text');
    await closeAllPostgresPools();

    const poolA = getSharedPostgresPool(pgEnv.appUrl);
    const poolB = getSharedPostgresPool(pgEnv.appUrl);
    expect(poolA).toBe(poolB);
    expect(getActivePostgresPoolCount()).toBe(1);

    expect(pgGlobalTypes.getTypeParser(20, 'text')).toBe(globalInt8Before);
    expect(pgGlobalTypes.getTypeParser(20, 'text')('12345')).toBe('12345');

    const numRes = await poolA.query<{ big: number; cnt: number }>(
      'SELECT 9876543210::bigint AS big, COUNT(*) AS cnt FROM (VALUES (1), (2), (3)) AS t(x)'
    );
    expect(typeof numRes.rows[0]?.big).toBe('number');
    expect(numRes.rows[0]?.big).toBe(9876543210);
    expect(typeof numRes.rows[0]?.cnt).toBe('number');
    expect(numRes.rows[0]?.cnt).toBe(3);

    const cbRes = await new Promise<{ ok: number }>((resolve, reject) => {
      poolA.query('SELECT 7::bigint AS ok', (err: Error | null, res?: { rows: Array<{ ok: number }> }) => {
        if (err) reject(err);
        else resolve(res!.rows[0]!);
      });
    });
    expect(cbRes.ok).toBe(7);

    const spBefore = await poolA.query<{ search_path: string }>('SHOW search_path');

    const qGraph = quotePgSchema(graphSchema);
    for (const stmt of renderPostgresGraphDdl(graphSchema)) {
      await poolA.query(stmt);
    }
    for (const stmt of renderPostgresGraphDdl(graphSchema)) {
      await poolA.query(stmt);
    }

    // 1. Commit path via withPgTransaction
    await withPgTransaction(poolA, async (client) => {
      await client.query(
        `INSERT INTO ${qGraph}.project_metadata (key, value, updated_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`,
        ['schema_version', '1', 1700000000000]
      );
    });

    // 2. Rollback path via withPgTransaction (must revert partial insert and return all clients to idle)
    await expect(
      withPgTransaction(poolA, async (client) => {
        await client.query(
          `INSERT INTO ${qGraph}.project_metadata (key, value, updated_at) VALUES ($1, $2, $3)`,
          ['rolled_back_key', 'transient', 1700000000001]
        );
        throw new Error(`simulated crash on ${pgEnv.appUrl}`);
      })
    ).rejects.toSatisfy((err: Error) => {
      return (
        err.message.includes('simulated crash') &&
        (!pgEnv.appPassword || !err.message.includes(pgEnv.appPassword))
      );
    });

    expect(poolA.waitingCount).toBe(0);
    expect(poolA.idleCount).toBe(poolA.totalCount);

    // 3. Swallowing a failed SQL query inside a PG transaction puts the txn into aborted state;
    //    `COMMIT` returns tag `'ROLLBACK'` and `withPgTransaction` MUST throw instead of succeeding!
    await expect(
      withPgTransaction(poolA, async (client) => {
        await client.query('SELECT 1 / 0').catch(() => undefined);
        return 'would-have-silently-dropped-writes';
      })
    ).rejects.toThrow(/transaction aborted and rolled back on COMMIT/);

    expect(poolA.waitingCount).toBe(0);
    expect(poolA.idleCount).toBe(poolA.totalCount);

    const metaRes = await poolA.query<{ key: string; value: string; updated_at: number }>(
      `SELECT key, value, updated_at FROM ${qGraph}.project_metadata ORDER BY key`
    );
    expect(metaRes.rows).toEqual([
      { key: 'schema_version', value: '1', updated_at: 1700000000000 },
    ]);

    const spAfter = await poolA.query<{ search_path: string }>('SHOW search_path');
    expect(spAfter.rows[0]?.search_path).toBe(spBefore.rows[0]?.search_path);
  });

  it('enforces COLLATE "C", handles incompressible 4,000B ASCII/CJK qualified_name + >1.5MB docstring tsvector, and verifies graph/registry cascades under non-superuser appUrl', async () => {
    const pool = getSharedPostgresPool(pgEnv.appUrl);

    const roleCheck = await pool.query<{ usesuper: boolean; usecreatedb: boolean }>(
      'SELECT usesuper, usecreatedb FROM pg_user WHERE usename = current_user'
    );
    if (pgEnv.canManageRoles) {
      expect(roleCheck.rows[0]).toEqual({ usesuper: false, usecreatedb: false });
    } else {
      expect(roleCheck.rows).toHaveLength(1);
    }

    const distGraphSql = path.resolve(__dirname, '..', 'dist', 'backends', 'postgres', 'schema.graph.pg.sql');
    const srcGraphSql = path.resolve(__dirname, '..', 'src', 'backends', 'postgres', 'schema.graph.pg.sql');
    if (fs.existsSync(distGraphSql)) {
      expect(fs.readFileSync(distGraphSql, 'utf8')).toBe(fs.readFileSync(srcGraphSql, 'utf8'));
    }

    const qGraph = quotePgSchema(graphSchema);
    const regSchema = toPgRegistrySchema(regDbSlug);
    expect(regSchema.startsWith('codegraph_registry_')).toBe(true);
    const qReg = quotePgSchema(regSchema);

    for (const stmt of renderPostgresGraphDdl(graphSchema)) {
      await pool.query(stmt);
    }
    for (const stmt of renderPostgresRegistryDdl(regDbSlug)) {
      await pool.query(stmt);
    }

    // 1. Assert `pg_attribute` + `pg_collation` (`collname = 'C'`) on key/sorted/indexed/lowered columns!
    const colRes = await pool.query<{ table_name: string; col_name: string; coll_name: string | null }>(
      `SELECT c.relname AS table_name, a.attname AS col_name, co.collname AS coll_name
       FROM pg_attribute a
       JOIN pg_class c ON c.oid = a.attrelid
       JOIN pg_namespace n ON n.oid = c.relnamespace
       LEFT JOIN pg_collation co ON co.oid = a.attcollation
       WHERE n.nspname = ANY($1::text[])
         AND c.relkind = 'r'
         AND a.attnum > 0
         AND NOT a.attisdropped`,
      [[graphSchema, regSchema]]
    );
    const byCol = new Map(colRes.rows.map((r) => [`${r.table_name}.${r.col_name}`, r.coll_name]));
    const requiredCCollationCols = [
      'files.path',
      'file_contents.path',
      'nodes.id',
      'nodes.kind',
      'nodes.name',
      'nodes.name_lower',
      'nodes.qualified_name',
      'nodes.file_path',
      'edges.id',
      'edges.target',
      'edges.kind',
      'edges.source_file_path',
      'unresolved_refs.ref_id',
      'unresolved_refs.file_path',
      'unresolved_refs.name_tail',
      'unresolved_refs.failed_tail',
      'name_segment_vocab.segment',
      'name_segment_vocab.name',
      'project_metadata.key',
      'repos.repo_id',
      'repos.graph_database',
      'registry_files.repo_id',
      'registry_files.file_path',
      'symbol_defs.repo_id',
      'symbol_defs.file_path',
      'symbol_defs.symbol_norm',
      'symbol_defs.node_id',
      'symbol_refs.repo_id',
      'symbol_refs.file_path',
      'symbol_refs.edge_kind',
      'symbol_refs.node_id',
      'index_jobs.repo_id',
      'index_jobs.job_id',
      'job_planned_files.file_path',
      'job_events.job_id',
    ];
    for (const colKey of requiredCCollationCols) {
      expect(byCol.get(colKey), `expected COLLATE "C" on ${colKey}`).toBe('C');
    }

    // 2. Verify incompressible 4,000B ASCII qualified_name, 4,000B multi-byte CJK qualified_name,
    //    >1.5MB docstring + 500KB signature bounded tsvector, AND canonical 'type:' < 'type_alias:' sort!
    const incompressibleAsciiQName = clampIndexedString(
      `acme::${randomBytes(3000).toString('base64')}::chargeCard`,
      4000
    );
    expect(Buffer.byteLength(incompressibleAsciiQName, 'utf8')).toBe(4000);

    // Build distinct 3-byte CJK sequence (U+4E00..U+5400) so TOAST cannot trivially run-length compress it
    const distinctCjk = Array.from({ length: 1400 }, (_, i) => String.fromCodePoint(0x4e00 + i)).join('');
    const cjkQName = clampIndexedString(`モジュール::${distinctCjk}`, 4000);
    expect(Buffer.byteLength(cjkQName, 'utf8')).toBeGreaterThan(3990);
    expect(Buffer.byteLength(cjkQName, 'utf8')).toBeLessThanOrEqual(4000);

    // 1.5MB docstring + 500KB signature (exceeds PostgreSQL's 1 MiB tsvector limit without `left(...)` bounds!)
    const hugeDocTokens = Array.from({ length: 120_000 }, (_, i) => `doctok_${i}`).join(' ');
    expect(Buffer.byteLength(hugeDocTokens, 'utf8')).toBeGreaterThan(1_400_000);
    const hugeSigTokens = Array.from({ length: 45_000 }, (_, i) => `param_${i}: number`).join(', ');
    expect(Buffer.byteLength(hugeSigTokens, 'utf8')).toBeGreaterThan(500_000);

    await pool.query(
      `INSERT INTO ${qGraph}.files (path, content_hash, language, size, modified_at, indexed_at, node_count)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (path) DO UPDATE SET content_hash = EXCLUDED.content_hash`,
      ['src/payments.ts', 'abc123hash', 'typescript', 512, 1700000000, 1700000005, 2]
    );
    await pool.query(
      `INSERT INTO ${qGraph}.file_contents (path, content, content_hash)
       VALUES ($1, $2, $3)
       ON CONFLICT (path) DO UPDATE SET content = EXCLUDED.content`,
      ['src/payments.ts', stripNullBytes('export type Alpha = 1;\0'), 'abc123hash']
    );

    const insertNodeSql = `
      INSERT INTO ${qGraph}.nodes (
        id, kind, name, qualified_name, file_path, language,
        start_line, end_line, start_column, end_column,
        docstring, signature, is_exported, file_seq, updated_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6,
        $7, $8, $9, $10,
        $11, $12, $13, $14, $15
      ) ON CONFLICT (id) DO UPDATE SET updated_at = EXCLUDED.updated_at
    `;

    // Insert `'type_alias:beta'` BEFORE `'type:alpha'` to verify `ORDER BY id` sorts `'type:alpha'` first (`:` 0x3A < `_` 0x5F)!
    await pool.query(insertNodeSql, [
      'type_alias:beta',
      'type_alias',
      'BetaAlias',
      cjkQName,
      'src/payments.ts',
      'typescript',
      20,
      21,
      0,
      1,
      hugeDocTokens,
      hugeSigTokens,
      true,
      1,
      1700000005,
    ]);
    await pool.query(insertNodeSql, [
      'type:alpha',
      'type',
      'AlphaType',
      incompressibleAsciiQName,
      'src/payments.ts',
      'typescript',
      10,
      15,
      0,
      1,
      'Charges customer credit card via Stripe gateway',
      'AlphaType(amountCents: number): Promise<Receipt>',
      true,
      0,
      1700000005,
    ]);

    const byteOrderRes = await pool.query<{ id: string }>(
      `SELECT id FROM ${qGraph}.nodes ORDER BY id ASC`
    );
    expect(byteOrderRes.rows.map((r) => r.id)).toEqual(['type:alpha', 'type_alias:beta']);

    // Query both 4,000B qualified_names via `(left(qualified_name, 600) COLLATE "C")` index predicate
    for (const [expectedId, qn] of [
      ['type:alpha', incompressibleAsciiQName],
      ['type_alias:beta', cjkQName],
    ] as const) {
      const qnHit = await pool.query<{ id: string }>(
        `SELECT id FROM ${qGraph}.nodes
         WHERE (left(qualified_name, 600) COLLATE "C") = (left($1, 600) COLLATE "C")
           AND qualified_name = $1`,
        [qn]
      );
      expect(qnHit.rows).toEqual([{ id: expectedId }]);
    }

    // Dangling `edges.target` + canonical `(kind, target, line_key, col_key)` byte sort
    await pool.query(
      `INSERT INTO ${qGraph}.edges (
         id, target, kind, line_key, col_key, line, col, provenance, source_file_path
       ) VALUES
         ($1, 'type_alias:ext', 'references', 12, 2, 12, 2, 'scip', 'src/payments.ts'),
         ($1, 'type:ext', 'references', 11, 2, 11, 2, 'scip', 'src/payments.ts')
       ON CONFLICT (id, target, kind, line_key, col_key) DO NOTHING`,
      ['type:alpha']
    );
    const edgeOrder = await pool.query<{ target: string }>(
      `SELECT target FROM ${qGraph}.edges WHERE id = $1 ORDER BY kind ASC, target ASC, line_key ASC, col_key ASC`,
      ['type:alpha']
    );
    expect(edgeOrder.rows.map((r) => r.target)).toEqual(['type:ext', 'type_alias:ext']);

    // GIN full-text search over generated `search_tsv`
    const ftsHit = await pool.query<{ id: string; rank: number }>(
      `SELECT id, ts_rank_cd('{0.05, 0.1, 0.25, 1.0}', search_tsv, to_tsquery('simple', 'stripe:*')) AS rank
       FROM ${qGraph}.nodes
       WHERE search_tsv @@ to_tsquery('simple', 'stripe:*')`
    );
    expect(ftsHit.rows.length).toBe(1);
    expect(ftsHit.rows[0]?.id).toBe('type:alpha');
    expect(ftsHit.rows[0]?.rank).toBeGreaterThan(0);

    // Cascades on graph & registry tables
    await pool.query(`DELETE FROM ${qGraph}.files WHERE path = $1`, ['src/payments.ts']);
    expect(
      (await pool.query<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM ${qGraph}.file_contents`)).rows[0]?.cnt
    ).toBe(0);

    await pool.query(`DELETE FROM ${qGraph}.nodes WHERE id = ANY($1::text[])`, [
      ['type:alpha', 'type_alias:beta'],
    ]);
    expect(
      (await pool.query<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM ${qGraph}.edges`)).rows[0]?.cnt
    ).toBe(0);

    await pool.query(
      `INSERT INTO ${qReg}.repos (repo_id, graph_database, languages, writer_epoch)
       VALUES ($1, $2, $3, $4)`,
      ['acme/payments', graphSchema, ['typescript'], 1]
    );
    const symHash = createHash('sha256').update('scip-typescript npm acme 1.0 payments/charge().').digest();
    await pool.query(
      `INSERT INTO ${qReg}.symbol_defs (repo_id, file_path, symbol_hash, symbol_norm, symbol_full, node_id, kind)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      ['acme/payments', 'src/payments.ts', symHash, 'acme/payments/charge().', 'scip-typescript npm acme 1.0 payments/charge().', 'type:alpha', 'type']
    );
    await pool.query(
      `INSERT INTO ${qReg}.symbol_refs (repo_id, file_path, symbol_hash, edge_kind, symbol_norm, node_id, occ_count, first_line)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      ['acme/payments', 'src/checkout.ts', symHash, 'references', 'acme/payments/charge().', 'node:checkout:1', 2, 18]
    );
    await pool.query(
      `INSERT INTO ${qReg}.registry_files (repo_id, file_path, fingerprint) VALUES ($1, $2, $3)`,
      ['acme/payments', 'src/payments.ts', 'fp_1']
    );
    await pool.query(`DELETE FROM ${qReg}.repos WHERE repo_id = $1`, ['acme/payments']);
    for (const tbl of ['registry_files', 'symbol_defs', 'symbol_refs']) {
      const c = await pool.query<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM ${qReg}."${tbl}"`);
      expect(c.rows[0]?.cnt).toBe(0);
    }
  });

  it('negotiates sslmode=prefer and sslmode=allow live against PostgreSQL, enforces zero GCP egress on store/preflight stubs, and refreshes SPANNERCG_POSTGRES_PASSWORD_CMD live on ALTER ROLE', async () => {
    // 1. Live sslmode=prefer (attempts TLS, receives 'N' on non-TLS server, falls back to plaintext & caches)
    //    and live sslmode=allow (attempts plaintext first)
    const mkModeUrl = (mode: 'prefer' | 'allow') => {
      const u = new URL(pgEnv.appUrl);
      u.searchParams.set('sslmode', mode);
      return u.toString();
    };

    for (const mode of ['prefer', 'allow'] as const) {
      const modePool = createPostgresPool(mkModeUrl(mode), { max: 4 });
      try {
        // Concurrent initial Promise.all queries on a cold `prefer`/`allow` pool MUST all succeed!
        const [r1, r2, r3] = await Promise.all([
          modePool.query<{ ok: number }>('SELECT 101::bigint AS ok'),
          modePool.query<{ ok: number }>('SELECT 102::bigint AS ok'),
          modePool.query<{ ok: number }>('SELECT 103::bigint AS ok'),
        ]);
        expect([r1.rows[0]?.ok, r2.rows[0]?.ok, r3.rows[0]?.ok]).toEqual([101, 102, 103]);
      } finally {
        await modePool.end();
      }
    }

    // 2. Zero-GCP-egress verification under preloaded `egress-guard.cjs` + non-existent ADC
    const savedAdc = process.env.GOOGLE_APPLICATION_CREDENTIALS;
    process.env.GOOGLE_APPLICATION_CREDENTIALS = '/nonexistent/spannercg-pg-no-adc.json';
    const seamSchema = `${graphSchema}-seam`;
    try {
      const stubCfg = {
        backend: 'postgres' as const,
        instance: 'postgres',
        database: seamSchema,
        postgresUrl: pgEnv.appUrl,
      };
      const pfMissing = await preflightSpanner(stubCfg);
      expect(pfMissing).toEqual({
        checked: true,
        ok: true,
        instanceExists: true,
        databaseExists: false,
        hasGraph: false,
      });

      const pgGraph = await SpannerStore.create(stubCfg);
      try {
        expect(await pgGraph.getMetadata('schema_version')).toBeNull();
        await pgGraph.setMetadata('schema_version', '1');
        const pfStamped = await preflightSpanner(stubCfg);
        expect(pfStamped).toEqual({
          checked: true,
          ok: true,
          instanceExists: true,
          databaseExists: true,
          hasGraph: true,
        });

        // Unprivileged `readerUrl` role (without GRANT USAGE on `seamSchema`):
        // `to_regnamespace` + `has_schema_privilege` MUST detect physical existence AND surface `ok: false` privilege error!
        if (pgEnv.canManageRoles) {
          const pfReaderDenied = await preflightSpanner({
            ...stubCfg,
            postgresUrl: pgEnv.readerUrl,
          });
          expect(pfReaderDenied.ok).toBe(false);
          expect(pfReaderDenied.databaseExists).toBe(true);
          expect(pfReaderDenied.error).toMatch(/Insufficient PostgreSQL privileges/);
          await closePostgresPool(pgEnv.readerUrl);
        }

        const reopened = SpannerStore.open(stubCfg);
        expect(await reopened.getNodeAndEdgeCount()).toEqual({ nodes: 0, edges: 0 });
        await reopened.close();
        await pgGraph.dropDatabase();
      } finally {
        await pgGraph.close();
      }

      const regStubCfg = {
        backend: 'postgres' as const,
        instance: 'postgres',
        database: `reg-p1c-${process.pid % 10000}`,
        postgresUrl: pgEnv.appUrl,
      };
      // Unmodified upstream `probeRegistry()` (`src/setup/engineer.ts`) relies on numeric gRPC `.code` (5 / 7 / 16)!
      const missingProbe = await probeRegistry(regStubCfg);
      expect(missingProbe).toMatchObject({ ok: false, code: 'NOT_FOUND' });

      const pgReg = await RegistryStore.openOrCreate(regStubCfg);
      try {
        expect(await probeRegistry(regStubCfg)).toEqual({ ok: true, repoCount: 0 });
        if (pgEnv.canManageRoles) {
          const deniedProbe = await probeRegistry({
            ...regStubCfg,
            postgresUrl: pgEnv.readerUrl,
          });
          expect(deniedProbe).toMatchObject({ ok: false, code: 'PERMISSION_DENIED' });
          await closePostgresPool(pgEnv.readerUrl);

          const badPwUrl = new URL(pgEnv.appUrl);
          badPwUrl.password = 'definitely_wrong_pw_probe';
          const unauthProbe = await probeRegistry({
            ...regStubCfg,
            postgresUrl: badPwUrl.toString(),
          });
          expect(unauthProbe).toMatchObject({ ok: false, code: 'UNAUTHENTICATED' });
          expect(unauthProbe.message).not.toContain('definitely_wrong_pw_probe');
          await closePostgresPool(badPwUrl.toString());
        }
        expect(await pgReg.listRepos()).toEqual([]);
        await pgReg.dropDatabase();
      } finally {
        await pgReg.close();
      }
    } finally {
      if (savedAdc === undefined) delete process.env.GOOGLE_APPLICATION_CREDENTIALS;
      else process.env.GOOGLE_APPLICATION_CREDENTIALS = savedAdc;
    }

    // 3. Live SPANNERCG_POSTGRES_PASSWORD_CMD token caching + live ALTER ROLE ... WITH PASSWORD rotation
    const tokenDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-p1a-iam-'));
    const tokenFile = path.join(tokenDir, 'token');
    const countFile = path.join(tokenDir, 'invocations');
    const origPassword = pgEnv.appPassword;
    fs.writeFileSync(tokenFile, origPassword, { mode: 0o600 });
    fs.writeFileSync(countFile, '0', { mode: 0o600 });

    const passwordlessUrl = stripPostgresUrlCredentials(pgEnv.appUrl);
    if (origPassword) {
      expect(passwordlessUrl).not.toContain(origPassword);
    }

    const passwordCmd = `c=$(cat "${countFile}"); echo $((c + 1)) > "${countFile}"; cat "${tokenFile}"`;
    const pool = createPostgresPool(passwordlessUrl, {
      max: 3,
      passwordCommand: passwordCmd,
      passwordCacheTtlMs: 300_000,
    });

    let c1: Awaited<ReturnType<typeof pool.connect>> | null = null;
    let c2: Awaited<ReturnType<typeof pool.connect>> | null = null;

    try {
      [c1, c2] = await Promise.all([pool.connect(), pool.connect()]);
      const r1 = await c1.query<{ v: number }>('SELECT 11::bigint AS v');
      const r2 = await c2.query<{ v: number }>('SELECT 22::bigint AS v');
      expect(r1.rows[0]?.v).toBe(11);
      expect(r2.rows[0]?.v).toBe(22);
      expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(1);

      if (pgEnv.canManageRoles) {
        const rotatedPass = `rds_iam_rotated_${Date.now()}`;
        await pgEnv.rotateAppPassword(rotatedPass);
        fs.writeFileSync(tokenFile, rotatedPass, { mode: 0o600 });

        const c3 = await pool.connect();
        try {
          const r3 = await c3.query<{ v: number }>('SELECT 33::bigint AS v');
          expect(r3.rows[0]?.v).toBe(33);
        } finally {
          c3.release(true);
        }
        expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(2);

        const rotatedPass2 = `rds_iam_rotated2_${Date.now()}`;
        await pgEnv.rotateAppPassword(rotatedPass2);
        fs.writeFileSync(tokenFile, rotatedPass2, { mode: 0o600 });

        const qRes = await pool.query<{ v: number }>('SELECT 44::bigint AS v');
        expect(qRes.rows[0]?.v).toBe(44);
        expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(3);

        const idleClient = await pool.connect();
        idleClient.release(true);

        await pgEnv.rotateAppPassword(`rds_iam_rotated3_${Date.now()}`);
        const wrongToken = 'definitely_wrong_iam_token_secret';
        fs.writeFileSync(tokenFile, wrongToken, { mode: 0o600 });
        await expect(pool.query('SELECT 55')).rejects.toSatisfy((err: Error & { code?: string }) => {
          return err.code === '28P01' && !err.message.includes(wrongToken);
        });
        expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(4);
      } else {
        // External restricted pooler (e.g. PgBouncer without CREATEROLE): still verify
        // a 3rd checkout uses the cached dynamic command output without re-spawning.
        const c3 = await pool.connect();
        try {
          const r3 = await c3.query<{ v: number }>('SELECT 33::bigint AS v');
          expect(r3.rows[0]?.v).toBe(33);
        } finally {
          c3.release(true);
        }
        expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(1);
      }
    } finally {
      if (c1) c1.release(true);
      if (c2) c2.release(true);
      await pool.end().catch(() => undefined);
      if (pgEnv.canManageRoles) {
        await pgEnv.rotateAppPassword(origPassword);
      }
      fs.rmSync(tokenDir, { recursive: true, force: true });
    }
  });
});

/**
 * Phase 0 Mechanical Harness Self-Test (`__tests__/harness-smoke-pg.test.ts`).
 *
 * Verifies against a LIVE PostgreSQL server (ephemeral `$TMPDIR` `pg_ctl` or CI
 * service container) with `egress-guard.cjs` preloaded in-process:
 *   1. Zero non-loopback or GCP DNS/TCP egress (`egress-guard.cjs`).
 *   2. AWS RDS least-privilege role enforcement: `appUrl` is non-superuser &
 *      non-CREATEDB, can create per-repo schemas (`cg-...`) + `UNNEST` bulk
 *      idempotent upserts, while `readerUrl` can `SELECT` and is denied `DELETE`/`DROP`.
 *   3. Scoped `INT8` (`OID 20`) -> JS `number` deserialization without mutating
 *      global `pg.types`.
 *   4. Dynamic password rotation callback (`SPANNERCG_POSTGRES_PASSWORD_CMD`
 *      pattern for AWS RDS 15-minute IAM auth tokens).
 *   5. Upstream `@param` -> `$N` oracle query adapter compatibility.
 */

import { it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { types as pgGlobalTypes } from 'pg';
import {
  createRowOracleQueryFn,
  createScopedPgPool,
  describePg,
  quoteTestSchema,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

describePg('Phase 0 PostgreSQL harness, AWS RDS role simulation & mechanical guards', () => {
  let pgEnv: PgTestEnvironment;
  const repoSchema = `cg-harness-smoke-${process.pid % 100000}`;

  beforeAll(async () => {
    pgEnv = await requirePg();
  });

  it('connects as a non-superuser role, enforces schema-per-repo permissions, and preserves scoped INT8 -> number parsing', async () => {
    const globalBefore = pgGlobalTypes.getTypeParser(20, 'text');
    const appPool = createScopedPgPool(pgEnv.appUrl, { max: 4 });
    const qSchema = quoteTestSchema(repoSchema);

    try {
      // Global pg.types must remain untouched (`string` parser for OID 20).
      expect(pgGlobalTypes.getTypeParser(20, 'text')).toBe(globalBefore);
      expect(pgGlobalTypes.getTypeParser(20, 'text')('42')).toBe('42');

      // Verify non-superuser role in ephemeral & provisioned modes
      if (pgEnv.appUrl !== pgEnv.adminUrl) {
        const roleRes = await appPool.query<{ usesuper: boolean; usecreatedb: boolean }>(
          'SELECT usesuper, usecreatedb FROM pg_user WHERE usename = current_user'
        );
        expect(roleRes.rows[0]?.usesuper).toBe(false);
        expect(roleRes.rows[0]?.usecreatedb).toBe(false);
      }

      // Schema-per-repo creation + columnar UNNEST idempotent upsert + BIGINT count
      await appPool.query(`CREATE SCHEMA IF NOT EXISTS ${qSchema}`);
      await appPool.query(`
        CREATE TABLE ${qSchema}.nodes (
          id TEXT PRIMARY KEY,
          kind TEXT NOT NULL,
          name TEXT NOT NULL,
          name_lower TEXT GENERATED ALWAYS AS (lower(name)) STORED,
          start_line BIGINT NOT NULL
        )
      `);

      const upsertSql = `
        INSERT INTO ${qSchema}.nodes (id, kind, name, start_line)
        SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::bigint[])
        ON CONFLICT (id) DO UPDATE SET
          kind = EXCLUDED.kind,
          name = EXCLUDED.name,
          start_line = EXCLUDED.start_line
      `;
      const ids = ['fn:1', 'fn:2'];
      const kinds = ['function', 'class'];
      const names = ['chargeCard', 'PaymentGateway'];
      const lines = [10, 42];

      // Execute twice to verify idempotent retry safety
      await appPool.query(upsertSql, [ids, kinds, names, lines]);
      await appPool.query(upsertSql, [ids, kinds, names, lines]);

      const countRes = await appPool.query<{ cnt: number; max_line: number }>(
        `SELECT COUNT(*) AS cnt, MAX(start_line) AS max_line FROM ${qSchema}.nodes`
      );
      expect(typeof countRes.rows[0]?.cnt).toBe('number');
      expect(countRes.rows[0]?.cnt).toBe(2);
      expect(typeof countRes.rows[0]?.max_line).toBe('number');
      expect(countRes.rows[0]?.max_line).toBe(42);

      // Verify `@param` -> `$N` oracle query adapter
      const gq = createRowOracleQueryFn(appPool, repoSchema);
      const sampled = await gq<{ name: string; name_lower: string; start_line: number }>(
        'SELECT name, name_lower, start_line FROM nodes WHERE id = @id',
        { id: 'fn:1' }
      );
      expect(sampled).toEqual([
        { name: 'chargeCard', name_lower: 'chargecard', start_line: 10 },
      ]);

      // Verify read-only engineer role (`readerUrl`) can SELECT but cannot mutate
      if (pgEnv.readerUrl !== pgEnv.appUrl) {
        await pgEnv.grantReaderSchemaAccess(repoSchema);
        const readerPool = createScopedPgPool(pgEnv.readerUrl, { max: 2 });
        try {
          const roRows = await readerPool.query<{ cnt: number }>(
            `SELECT COUNT(*) AS cnt FROM ${qSchema}.nodes`
          );
          expect(roRows.rows[0]?.cnt).toBe(2);

          await expect(
            readerPool.query(`DELETE FROM ${qSchema}.nodes WHERE id = 'fn:1'`)
          ).rejects.toThrow(/permission denied/i);
        } finally {
          await readerPool.end();
        }
      }
    } finally {
      await appPool.query(`DROP SCHEMA IF EXISTS ${qSchema} CASCADE`).catch(() => undefined);
      await appPool.end();
    }
  });

  it('rotates dynamic credentials seamlessly via async passwordCommand (AWS RDS IAM token simulation)', async () => {
    if (pgEnv.appUrl === pgEnv.adminUrl) {
      // Running against an externally restricted single-role endpoint (e.g. PgBouncer):
      // still verify dynamic passwordCommand executes cleanly against the active password.
      const pool = createScopedPgPool(pgEnv.appUrl, {
        max: 1,
        passwordProvider: async () => pgEnv.appPassword,
      });
      try {
        const r = await pool.query<{ ok: number }>('SELECT 1 AS ok');
        expect(r.rows[0]?.ok).toBe(1);
      } finally {
        await pool.end();
      }
      return;
    }

    const tokenDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-rds-token-'));
    const tokenFile = path.join(tokenDir, 'current-token');
    fs.writeFileSync(tokenFile, pgEnv.appPassword, { mode: 0o600 });

    const dynamicPool = createScopedPgPool(pgEnv.appUrl, {
      max: 1,
      passwordCommand: `cat "${tokenFile}"`,
    });

    try {
      const r1 = await dynamicPool.query<{ ok: number }>('SELECT 1 AS ok');
      expect(r1.rows[0]?.ok).toBe(1);

      // Rotate role password on server & update token file (simulating 15-min RDS IAM refresh)
      const rotatedPass = `rds_iam_tok_${Date.now()}`;
      await pgEnv.rotateAppPassword(rotatedPass);
      fs.writeFileSync(tokenFile, rotatedPass, { mode: 0o600 });

      // Force a fresh physical connection through a second pool reading the same command
      const refreshedPool = createScopedPgPool(pgEnv.appUrl, {
        max: 1,
        passwordCommand: `cat "${tokenFile}"`,
      });
      try {
        const r2 = await refreshedPool.query<{ ok: number }>('SELECT 2 AS ok');
        expect(r2.rows[0]?.ok).toBe(2);
      } finally {
        await refreshedPool.end();
      }
    } finally {
      await dynamicPool.end();
      fs.rmSync(tokenDir, { recursive: true, force: true });
    }
  });
});

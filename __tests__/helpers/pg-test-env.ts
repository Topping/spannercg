/**
 * Shared Sandboxed & CI PostgreSQL Test Harness (`__tests__/helpers/pg-test-env.ts`).
 *
 * Capabilities:
 *   1. External Mode (`SPANNERCG_POSTGRES_URL` set): connects to GitHub Actions
 *      service containers (PG 14, PG 17, PgBouncer transaction pooler) or Docker.
 *   2. Ephemeral Sandboxed Mode (`SPANNERCG_POSTGRES_URL` unset): discovers local
 *      `initdb` + `pg_ctl` (`/usr/lib/postgresql/<ver>/bin`, `SPANNERCG_PG_BIN_DIR`,
 *      or `PATH`) and boots an isolated, unprivileged `$TMPDIR` PostgreSQL cluster
 *      on a random `127.0.0.1:<port>` in ~300ms — zero Docker daemon required,
 *      zero cross-worktree collisions, and 100% compatible with `egress-guard.cjs`.
 *   3. Local AWS RDS Least-Privilege Simulation: provisions a non-superuser,
 *      non-`CREATEDB` writer role (`appUrl`) and a `SELECT`-only engineer role
 *      (`readerUrl`), plus dynamic async password-callback testing (`REQ-AWS-01..03`).
 *   4. Upstream Oracle Adapter (`createRowOracleAdapters`): translates `@named`
 *      parameters from `__tests__/helpers/row-sample-oracle.ts` to `$1..$N`
 *      schema-qualified queries so `sampledRowOracle` runs unmodified.
 */

import { afterAll, describe } from 'vitest';
import { execFile, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { promisify } from 'node:util';
import { Pool, types as pgGlobalTypes, type PoolConfig } from 'pg';

const execFileAsync = promisify(execFile);

export function findPgBinDir(env: NodeJS.ProcessEnv = process.env): string | null {
  const explicit = env.SPANNERCG_PG_BIN_DIR?.trim();
  if (explicit && fs.existsSync(path.join(explicit, 'pg_ctl'))) {
    return explicit;
  }

  for (const dir of (env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    if (
      fs.existsSync(path.join(dir, 'pg_ctl')) &&
      fs.existsSync(path.join(dir, 'initdb'))
    ) {
      return dir;
    }
  }

  const ubuntuRoot = '/usr/lib/postgresql';
  if (fs.existsSync(ubuntuRoot)) {
    const versions = fs
      .readdirSync(ubuntuRoot)
      .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
    for (let i = versions.length - 1; i >= 0; i--) {
      const candidate = path.join(ubuntuRoot, versions[i]!, 'bin');
      if (
        fs.existsSync(path.join(candidate, 'pg_ctl')) &&
        fs.existsSync(path.join(candidate, 'initdb'))
      ) {
        return candidate;
      }
    }
  }
  return null;
}

export const PG_REQUIRED = process.env.SPANNERCG_PG_REQUIRED === '1';
export const PG_EXTERNAL_URL = process.env.SPANNERCG_POSTGRES_URL?.trim() || '';
export const PG_LOCAL_BIN_DIR = findPgBinDir();
export const PG_ENABLED = Boolean(PG_EXTERNAL_URL || PG_LOCAL_BIN_DIR || PG_REQUIRED);

/**
 * Mirrors `describeOmni`: skips cleanly during fast offline unit-only runs when
 * Postgres isn't installed and `SPANNERCG_PG_REQUIRED` isn't set, while running
 * unconditionally (and failing hard via `requirePg()` if unavailable) whenever
 * `SPANNERCG_PG_REQUIRED=1` or Postgres binaries/URL are present.
 */
export const describePg = describe.runIf(PG_ENABLED);

export interface PgTestEnvironment {
  readonly mode: 'external' | 'ephemeral';
  readonly host: string;
  readonly port: number;
  readonly database: string;
  /** Superuser / cluster-owner URL (for fault-injection & role-rotation tests ONLY). */
  readonly adminUrl: string;
  /** Non-superuser, non-CREATEDB writer URL mirroring an AWS RDS writer role. */
  readonly appUrl: string;
  readonly appUser: string;
  readonly appPassword: string;
  /** Read-only engineer URL mirroring an AWS RDS reader role. */
  readonly readerUrl: string;
  readonly readerUser: string;
  /** True when least-privilege `appUrl` & `readerUrl` roles were provisioned (always true in `ephemeral` mode). */
  readonly canManageRoles: boolean;
  /** Grant `USAGE` + `SELECT` on a newly created repo/registry schema to `readerUser`. */
  grantReaderSchemaAccess(schemaName: string): Promise<void>;
  /** Rotate `appUser`'s password live on the server to test dynamic IAM token callbacks. */
  rotateAppPassword(newPassword: string): Promise<string>;
  /** Close shared Postgres pools and tear down any ephemeral `$TMPDIR` `pg_ctl` cluster. */
  stop(): Promise<void>;
}

let activeEnvPromise: Promise<PgTestEnvironment> | null = null;
let ephemeralCleanup: (() => void) | null = null;

async function closeSharedPoolsBounded(timeoutMs = 3_000): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      import('../../src/backends/postgres/pg-pool').then((m) => m.closeAllPostgresPools()),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, timeoutMs);
      }),
    ]);
  } catch {
    /* best-effort pool drain */
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

// Registered at module import time so Vitest's LIFO `afterAll` stack executes
// this LAST after all `describePg` / file-level `afterAll` teardown hooks finish.
afterAll(async () => {
  const pending = activeEnvPromise;
  if (!pending) return;
  const env = await pending.catch(() => null);
  await env?.stop();
});

process.on('exit', () => {
  if (ephemeralCleanup) {
    try {
      ephemeralCleanup();
    } catch {
      /* best-effort exit cleanup */
    }
    ephemeralCleanup = null;
  }
});

function allocateLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

export function quoteTestSchema(schema: string): string {
  if (!/^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$/.test(schema)) {
    throw new Error(`Unsafe PostgreSQL test schema identifier: "${schema}"`);
  }
  return `"${schema.replace(/"/g, '""')}"`;
}

/**
 * Create a `pg.Pool` with a pool-scoped `INT8` (`OID 20`) -> JS `number` parser
 * (without mutating global `pg.types`) and optional dynamic `passwordCommand`
 * callback mirroring `SPANNERCG_POSTGRES_PASSWORD_CMD` / AWS RDS IAM auth.
 */
export function createScopedPgPool(
  connectionString: string,
  opts: {
    max?: number;
    passwordCommand?: string;
    passwordProvider?: () => string | Promise<string>;
    ssl?: PoolConfig['ssl'];
  } = {}
): Pool {
  const defaultInt8Parser = pgGlobalTypes.getTypeParser(20, 'text');
  const customTypes = {
    getTypeParser(oid: number, format?: 'text' | 'binary') {
      if (oid === 20 && (!format || format === 'text')) {
        return (val: string) => Number(val);
      }
      return pgGlobalTypes.getTypeParser(oid, format ?? 'text');
    },
  };

  // Sanity guard: global OID 20 parser remains untouched (`string`).
  if (pgGlobalTypes.getTypeParser(20, 'text') !== defaultInt8Parser) {
    throw new Error('Global pg.types OID 20 parser was unexpectedly mutated');
  }

  let dynamicPassword: PoolConfig['password'] | undefined;
  if (opts.passwordProvider) {
    dynamicPassword = opts.passwordProvider;
  } else if (opts.passwordCommand) {
    const cmd = opts.passwordCommand;
    dynamicPassword = async () => {
      const { stdout } = await execFileAsync('/bin/sh', ['-c', cmd], {
        timeout: 5_000,
        encoding: 'utf-8',
      });
      return stdout.trim();
    };
  }

  const parsedUrl = new URL(connectionString);
  const cfg: PoolConfig = {
    host: parsedUrl.hostname || '127.0.0.1',
    port: Number(parsedUrl.port || 5432),
    database: decodeURIComponent(parsedUrl.pathname.replace(/^\//, '') || 'postgres'),
    user: decodeURIComponent(parsedUrl.username || 'postgres'),
    password: dynamicPassword ?? decodeURIComponent(parsedUrl.password || ''),
    max: opts.max ?? 8,
    idleTimeoutMillis: 10_000,
    connectionTimeoutMillis: 5_000,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    types: customTypes as any,
    ...(opts.ssl !== undefined ? { ssl: opts.ssl } : {}),
  };

  const pool = new Pool(cfg);
  pool.on('error', () => {
    /* ignore idle-client socket disconnects during pg_ctl immediate stop */
  });
  return pool;
}

async function provisionLeastPrivilegeRoles(
  adminUrl: string,
  baseUrl: URL,
  opts: { requireRoles?: boolean } = {}
): Promise<{
  appUser: string;
  appPassword: string;
  appUrl: string;
  readerUser: string;
  readerUrl: string;
  canManageRoles: boolean;
}> {
  const suffix = `${process.pid}_${Math.floor(Math.random() * 10000)}`;
  const appUser = `cg_app_${suffix}`;
  const readerUser = `cg_ro_${suffix}`;
  const appPassword = `pw_app_${randomBytes(8).toString('hex')}`;
  const readerPassword = `pw_ro_${randomBytes(8).toString('hex')}`;
  const dbName = baseUrl.pathname.replace(/^\//, '') || 'postgres';

  const pool = createScopedPgPool(adminUrl, { max: 2 });
  try {
    await pool.query('SELECT 1');
    try {
      await pool.query(
        `CREATE ROLE "${appUser}" LOGIN PASSWORD '${appPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE`
      );
      await pool.query(
        `CREATE ROLE "${readerUser}" LOGIN PASSWORD '${readerPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE`
      );
      await pool.query(
        `GRANT CONNECT, CREATE, TEMPORARY ON DATABASE "${dbName}" TO "${appUser}"`
      );
      await pool.query(`GRANT CONNECT ON DATABASE "${dbName}" TO "${readerUser}"`);

      const mkUrl = (user: string, pass: string): string => {
        const u = new URL(baseUrl.toString());
        u.username = encodeURIComponent(user);
        u.password = encodeURIComponent(pass);
        return u.toString();
      };
      const candidateAppUrl = mkUrl(appUser, appPassword);
      const candidateReaderUrl = mkUrl(readerUser, readerPassword);

      // Verify newly created roles can actually authenticate through the target endpoint
      // (a PgBouncer / RDS Proxy endpoint with a static userlist.txt can execute CREATE ROLE
      // if its backend user has CREATEROLE, yet reject client logins as the new role).
      const probeApp = createScopedPgPool(candidateAppUrl, { max: 1 });
      const probeReader = createScopedPgPool(candidateReaderUrl, { max: 1 });
      try {
        await Promise.all([probeApp.query('SELECT 1'), probeReader.query('SELECT 1')]);
      } catch (probeErr) {
        await pool
          .query(`REVOKE ALL PRIVILEGES ON DATABASE "${dbName}" FROM "${appUser}", "${readerUser}"`)
          .catch(() => undefined);
        await pool.query(`DROP ROLE IF EXISTS "${appUser}", "${readerUser}"`).catch(() => undefined);
        throw probeErr;
      } finally {
        await Promise.all([
          probeApp.end().catch(() => undefined),
          probeReader.end().catch(() => undefined),
        ]);
      }

      return {
        appUser,
        appPassword,
        appUrl: candidateAppUrl,
        readerUser,
        readerUrl: candidateReaderUrl,
        canManageRoles: true,
      };
    } catch (err) {
      if (opts.requireRoles) {
        throw err;
      }
      // Pre-restricted role or PgBouncer endpoint without CREATEROLE privilege:
      // use the supplied URL directly.
      return {
        appUser: decodeURIComponent(baseUrl.username || 'postgres'),
        appPassword: decodeURIComponent(baseUrl.password || ''),
        appUrl: adminUrl,
        readerUser: decodeURIComponent(baseUrl.username || 'postgres'),
        readerUrl: adminUrl,
        canManageRoles: false,
      };
    }
  } finally {
    await pool.end();
  }
}

async function bootPgEnvironment(): Promise<PgTestEnvironment> {
  if (PG_EXTERNAL_URL) {
    const parsed = new URL(PG_EXTERNAL_URL);
    const host = parsed.hostname || '127.0.0.1';
    const port = Number(parsed.port || 5432);
    const database = parsed.pathname.replace(/^\//, '') || 'postgres';
    const roles = await provisionLeastPrivilegeRoles(PG_EXTERNAL_URL, parsed);
    let currentAppPass = roles.appPassword;

    return {
      mode: 'external',
      host,
      port,
      database,
      adminUrl: PG_EXTERNAL_URL,
      appUrl: roles.appUrl,
      appUser: roles.appUser,
      get appPassword() {
        return currentAppPass;
      },
      readerUrl: roles.readerUrl,
      readerUser: roles.readerUser,
      canManageRoles: roles.canManageRoles,
      async grantReaderSchemaAccess(schemaName: string): Promise<void> {
        if (!roles.canManageRoles) return;
        const qSchema = quoteTestSchema(schemaName);
        const adminPool = createScopedPgPool(PG_EXTERNAL_URL, { max: 1 });
        try {
          await adminPool.query(`GRANT USAGE ON SCHEMA ${qSchema} TO "${roles.readerUser}"`);
          await adminPool.query(
            `GRANT SELECT ON ALL TABLES IN SCHEMA ${qSchema} TO "${roles.readerUser}"`
          );
          await adminPool
            .query(
              `ALTER DEFAULT PRIVILEGES FOR ROLE "${roles.appUser}" IN SCHEMA ${qSchema} GRANT SELECT ON TABLES TO "${roles.readerUser}"`
            )
            .catch(() => undefined);
        } finally {
          await adminPool.end();
        }
      },
      async rotateAppPassword(newPassword: string): Promise<string> {
        if (!roles.canManageRoles) {
          throw new Error('Cannot rotate password when connected without CREATEROLE privileges');
        }
        const escaped = newPassword.replace(/'/g, "''");
        const adminPool = createScopedPgPool(PG_EXTERNAL_URL, { max: 1 });
        try {
          await adminPool.query(`ALTER ROLE "${roles.appUser}" WITH PASSWORD '${escaped}'`);
          currentAppPass = newPassword;
          const u = new URL(roles.appUrl);
          u.password = encodeURIComponent(newPassword);
          return u.toString();
        } finally {
          await adminPool.end();
        }
      },
      async stop(): Promise<void> {
        activeEnvPromise = null;
        await closeSharedPoolsBounded();
      },
    };
  }

  const binDir = findPgBinDir();
  if (!binDir) {
    throw new Error(
      'PostgreSQL integration tests require either `SPANNERCG_POSTGRES_URL` or local PostgreSQL binaries (`pg_ctl`/`initdb`).\n' +
        'On Ubuntu / WSL2 install once via:\n' +
        '  sudo apt-get update && sudo apt-get install -y postgresql postgresql-contrib'
    );
  }

  const initdbBin = path.join(binDir, 'initdb');
  const pgCtlBin = path.join(binDir, 'pg_ctl');
  const baseTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spannercg-pg-'));
  const dataDir = path.join(baseTmp, 'data');
  const sockDir = path.join(baseTmp, 'sock');
  const pwFile = path.join(baseTmp, 'pwfile');
  const logFile = path.join(baseTmp, 'postgres.log');
  fs.mkdirSync(sockDir, { recursive: true, mode: 0o700 });

  const adminUser = 'cg_admin';
  const adminPass = `pw_adm_${randomBytes(8).toString('hex')}`;
  fs.writeFileSync(pwFile, `${adminPass}\n`, { mode: 0o600 });

  const port = await allocateLoopbackPort();
  const database = 'spannercg';

  const cleanEnv: NodeJS.ProcessEnv = {
    ...process.env,
    LC_ALL: 'C',
    LANG: 'C',
  };

  execFileSync(
    initdbBin,
    [
      '-D',
      dataDir,
      '-U',
      adminUser,
      `--pwfile=${pwFile}`,
      '--encoding=UTF8',
      '--locale=C',
      '-A',
      'scram-sha-256',
    ],
    { env: cleanEnv, stdio: 'pipe' }
  );
  fs.rmSync(pwFile, { force: true });

  const pgOpts = [
    `-k "${sockDir}"`,
    '-h 127.0.0.1',
    `-p ${port}`,
    '-c shared_buffers=64MB',
    '-c fsync=off',
    '-c synchronous_commit=off',
    '-c full_page_writes=off',
    '-c max_connections=64',
  ].join(' ');

  execFileSync(pgCtlBin, ['-D', dataDir, '-l', logFile, '-o', pgOpts, '-w', 'start'], {
    env: cleanEnv,
    stdio: 'pipe',
  });

  ephemeralCleanup = () => {
    try {
      execFileSync(pgCtlBin, ['-D', dataDir, '-m', 'immediate', '-w', 'stop'], {
        env: cleanEnv,
        stdio: 'ignore',
      });
    } catch {
      /* ignore if already stopped */
    }
    try {
      fs.rmSync(baseTmp, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  };

  const bootstrapUrl = `postgresql://${adminUser}:${adminPass}@127.0.0.1:${port}/postgres`;
  const bootPool = createScopedPgPool(bootstrapUrl, { max: 1 });
  try {
    await bootPool.query(`CREATE DATABASE "${database}"`);
  } finally {
    await bootPool.end();
  }

  const adminUrl = `postgresql://${adminUser}:${adminPass}@127.0.0.1:${port}/${database}`;
  const adminPool = createScopedPgPool(adminUrl, { max: 1 });
  try {
    // Enable built-in contrib pg_trgm if packaged (optional fallback search).
    await adminPool.query('CREATE EXTENSION IF NOT EXISTS pg_trgm').catch(() => undefined);
    // Revoke default PUBLIC schema creation so `appUser` must use explicit per-repo schemas!
    await adminPool.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC').catch(() => undefined);
  } finally {
    await adminPool.end();
  }

  const parsedAdmin = new URL(adminUrl);
  const roles = await provisionLeastPrivilegeRoles(adminUrl, parsedAdmin, { requireRoles: true });
  let currentAppPass = roles.appPassword;

  return {
    mode: 'ephemeral',
    host: '127.0.0.1',
    port,
    database,
    adminUrl,
    appUrl: roles.appUrl,
    appUser: roles.appUser,
    get appPassword() {
      return currentAppPass;
    },
    readerUrl: roles.readerUrl,
    readerUser: roles.readerUser,
    canManageRoles: roles.canManageRoles,
    async grantReaderSchemaAccess(schemaName: string): Promise<void> {
      const qSchema = quoteTestSchema(schemaName);
      const pool = createScopedPgPool(adminUrl, { max: 1 });
      try {
        await pool.query(`GRANT USAGE ON SCHEMA ${qSchema} TO "${roles.readerUser}"`);
        await pool.query(
          `GRANT SELECT ON ALL TABLES IN SCHEMA ${qSchema} TO "${roles.readerUser}"`
        );
        await pool
          .query(
            `ALTER DEFAULT PRIVILEGES FOR ROLE "${roles.appUser}" IN SCHEMA ${qSchema} GRANT SELECT ON TABLES TO "${roles.readerUser}"`
          )
          .catch(() => undefined);
      } finally {
        await pool.end();
      }
    },
    async rotateAppPassword(newPassword: string): Promise<string> {
      const escaped = newPassword.replace(/'/g, "''");
      const pool = createScopedPgPool(adminUrl, { max: 1 });
      try {
        await pool.query(`ALTER ROLE "${roles.appUser}" WITH PASSWORD '${escaped}'`);
        currentAppPass = newPassword;
        const u = new URL(roles.appUrl);
        u.password = encodeURIComponent(newPassword);
        return u.toString();
      } finally {
        await pool.end();
      }
    },
    async stop(): Promise<void> {
      activeEnvPromise = null;
      await closeSharedPoolsBounded();
      if (ephemeralCleanup) {
        const fn = ephemeralCleanup;
        ephemeralCleanup = null;
        try {
          fn();
        } catch {
          /* best-effort cleanup */
        }
      }
    },
  };
}

/**
 * Acquire the shared PostgreSQL test environment (booting an ephemeral `$TMPDIR`
 * `pg_ctl` cluster if `SPANNERCG_POSTGRES_URL` is unset). Fails hard if Postgres
 * cannot be reached or started.
 */
export async function requirePg(): Promise<PgTestEnvironment> {
  if (!activeEnvPromise) {
    activeEnvPromise = bootPgEnvironment().catch((err) => {
      activeEnvPromise = null;
      throw err;
    });
  }
  return activeEnvPromise;
}

/**
 * Adapter enabling upstream's unmodified `sampledRowOracle` (`row-sample-oracle.ts`)
 * to query PostgreSQL schemas by rewriting `@param` binds to `$1..$N` and
 * qualifying bare data-plane table names with the target schema.
 */
export function createRowOracleQueryFn(
  pool: Pool,
  schemaName: string
): <T>(sql: string, params?: Record<string, unknown>) => Promise<T[]> {
  const qSchema = quoteTestSchema(schemaName);
  const tableRe =
    /\b(FROM|JOIN)\s+(nodes|edges|files|registry_files|symbol_defs|symbol_refs)\b/gi;

  return async <T>(sql: string, params: Record<string, unknown> = {}): Promise<T[]> => {
    const values: unknown[] = [];
    const indexByName = new Map<string, number>();

    const qualifiedSql = sql.replace(tableRe, (_m, kw: string, tbl: string) => {
      return `${kw} ${qSchema}.${tbl}`;
    });

    const parameterizedSql = qualifiedSql.replace(/@([a-zA-Z_][a-zA-Z0-9_]*)/g, (_m, name: string) => {
      let idx = indexByName.get(name);
      if (idx === undefined) {
        if (!(name in params)) {
          throw new Error(`Missing SQL bind parameter @${name} in oracle query: ${sql}`);
        }
        values.push(params[name]);
        idx = values.length;
        indexByName.set(name, idx);
      }
      return `$${idx}`;
    });

    const res = await pool.query(parameterizedSql, values);
    return res.rows as T[];
  };
}

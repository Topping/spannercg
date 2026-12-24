/**
 * Shared Process-Wide PostgreSQL Pool Manager (`src/backends/postgres/pg-pool.ts`).
 *
 * Architectural invariants (`REQ-ISO-04`, `REQ-PAR-01`, `REQ-PAR-04`, `REQ-AWS-02..03`, `REQ-SEC-02`):
 *   1. Sole production module in `src/` permitted to import `pg`.
 *   2. Pool-scoped `OID 20` (`INT8` / `BIGINT`) -> JS `number` type parser;
 *      global `pg.types` is NEVER mutated.
 *   3. Decomposes URLs into discrete `{ host, port, database, user }` fields and
 *      NEVER passes `connectionString` into `new Pool(cfg)` so `pg` cannot
 *      clobber `password` callbacks or `ssl` options.
 *   4. Full `sslmode` (`disable`, `allow`, `prefer`, `no-verify`, `require`,
 *      `verify-ca`, `verify-full`) + `PGSSLROOTCERT` / `sslrootcert` support.
 *   5. Dynamic IAM token support via `SPANNERCG_POSTGRES_PASSWORD_CMD` with
 *      single-flight execution, configurable TTL cache (default 5 min), and
 *      automatic cache invalidation + transparent single retry on `28P01`.
 *   6. Transaction helper `withPgTransaction` guaranteeing `BEGIN`/`COMMIT`/`ROLLBACK`
 *      and `client.release()` in `finally` with zero leaked clients or session state.
 */

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import type * as tls from 'node:tls';
import { promisify } from 'node:util';
import {
  Pool,
  types as pgGlobalTypes,
  type PoolClient,
  type PoolConfig,
  type QueryResult,
  type QueryResultRow,
} from 'pg';
import {
  ALLOWED_PG_SSL_MODES,
  parsePostgresWhatwgUrl,
  redactPostgresError,
  validatePostgresUrl,
  type PgSslMode,
} from './pg-ident';

export type { Pool, PoolClient, PoolConfig, QueryResult, QueryResultRow };

const execFileAsync = promisify(execFile);

export const DEFAULT_PG_POOL_MAX = 16;
export const DEFAULT_PG_PASSWORD_CACHE_TTL_MS = 300_000;
export const DEFAULT_PG_PASSWORD_CMD_TIMEOUT_MS = 10_000;

export interface PostgresPoolOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly max?: number;
  readonly idleTimeoutMillis?: number;
  readonly connectionTimeoutMillis?: number;
  readonly allowExitOnIdle?: boolean;
  readonly sslMode?: PgSslMode | string;
  readonly sslRootCert?: string;
  readonly ssl?: PoolConfig['ssl'];
  readonly passwordCommand?: string;
  readonly passwordCacheTtlMs?: number;
  readonly passwordCommandTimeoutMs?: number;
  readonly passwordProvider?: () => string | Promise<string>;
}

export interface DecomposedPostgresPoolConfig {
  readonly poolConfig: PoolConfig;
  readonly cacheKey: string;
  readonly tokenCache: DynamicPasswordCache | null;
}

export interface PgTransactionClient {
  query<R extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: unknown[]
  ): Promise<QueryResult<R>>;
  release(err?: Error | boolean): void;
}

export interface PgQueryablePool {
  connect(): Promise<PgTransactionClient>;
}

export interface PgTransactionOptions {
  readonly isolationLevel?: 'READ COMMITTED' | 'REPEATABLE READ' | 'SERIALIZABLE';
  readonly readOnly?: boolean;
}

/**
 * Check whether an error carries PostgreSQL `SQLSTATE 28P01` (`invalid_password`).
 */
export function isInvalidPasswordError(err: unknown): boolean {
  return Boolean(
    err &&
      typeof err === 'object' &&
      (err as { code?: unknown }).code === '28P01'
  );
}

/**
 * Build a pool-scoped `pg` type-parser lookup that converts `OID 20` (`INT8` /
 * `BIGINT`) text values to JS `number` without mutating global `pg.types`.
 */
export function createScopedPgTypes(): {
  getTypeParser: (oid: number, format?: 'text' | 'binary') => (val: string) => unknown;
} {
  return {
    getTypeParser(oid: number, format?: 'text' | 'binary') {
      if (oid === 20 && (!format || format === 'text')) {
        return (val: string) => Number(val);
      }
      return pgGlobalTypes.getTypeParser(oid, format ?? 'text');
    },
  };
}

/**
 * Single-flight, TTL-cached dynamic password provider executing a shell command
 * (such as `aws rds generate-db-auth-token ...` configured via
 * `SPANNERCG_POSTGRES_PASSWORD_CMD`).
 */
export class DynamicPasswordCache {
  private cachedToken: string | null = null;
  private expiresAt = 0;
  private inFlight: Promise<string> | null = null;
  private readonly ttlMs: number;
  private readonly timeoutMs: number;
  private readonly env: NodeJS.ProcessEnv;

  constructor(
    private readonly command: string,
    opts?: {
      ttlMs?: number;
      timeoutMs?: number;
      env?: NodeJS.ProcessEnv;
    }
  ) {
    this.env = opts?.env ?? process.env;
    const rawEnvTtl = this.env.SPANNERCG_PG_PASSWORD_TTL_MS;
    const parsedEnvTtl =
      rawEnvTtl !== undefined && rawEnvTtl.trim() !== '' ? Number(rawEnvTtl) : undefined;
    const effectiveTtl =
      opts?.ttlMs !== undefined
        ? opts.ttlMs
        : parsedEnvTtl !== undefined && Number.isFinite(parsedEnvTtl)
          ? parsedEnvTtl
          : DEFAULT_PG_PASSWORD_CACHE_TTL_MS;
    this.ttlMs = Math.max(0, Math.trunc(effectiveTtl));
    this.timeoutMs = Math.max(100, Math.trunc(opts?.timeoutMs ?? DEFAULT_PG_PASSWORD_CMD_TIMEOUT_MS));
  }

  hasCachedToken(): boolean {
    return this.cachedToken !== null && Date.now() < this.expiresAt;
  }

  invalidate(): void {
    this.cachedToken = null;
    this.expiresAt = 0;
  }

  async getPassword(): Promise<string> {
    if (this.cachedToken !== null && this.ttlMs > 0 && Date.now() < this.expiresAt) {
      return this.cachedToken;
    }
    if (this.inFlight) {
      return this.inFlight;
    }

    const run = async (): Promise<string> => {
      const shell = process.platform === 'win32' ? 'cmd.exe' : '/bin/sh';
      const args =
        process.platform === 'win32'
          ? ['/d', '/s', '/c', this.command]
          : ['-c', this.command];
      try {
        const { stdout } = await execFileAsync(shell, args, {
          timeout: this.timeoutMs,
          encoding: 'utf8',
          env: this.env,
        });
        const token = stdout.trim();
        if (!token) {
          throw new Error(
            'SPANNERCG_POSTGRES_PASSWORD_CMD produced empty stdout (expected a password or IAM auth token).'
          );
        }
        if (this.ttlMs > 0) {
          this.cachedToken = token;
          this.expiresAt = Date.now() + this.ttlMs;
        }
        return token;
      } catch (err) {
        this.invalidate();
        throw redactPostgresError(err);
      } finally {
        this.inFlight = null;
      }
    };

    this.inFlight = run();
    return this.inFlight;
  }
}

/**
 * Resolve `PoolConfig['ssl']` from `sslmode` (`disable`, `allow`, `prefer`,
 * `no-verify`, `require`, `verify-ca`, `verify-full`) and `sslrootcert` /
 * `PGSSLROOTCERT`.
 */
export function resolvePostgresSslConfig(opts: {
  sslMode?: string | null;
  sslRootCert?: string | null;
  explicitSsl?: PoolConfig['ssl'];
}): { ssl: PoolConfig['ssl']; sslFingerprint: string } {
  if (opts.explicitSsl !== undefined) {
    const fp =
      typeof opts.explicitSsl === 'boolean'
        ? `bool:${String(opts.explicitSsl)}`
        : 'custom:' + createHash('sha256').update(JSON.stringify(opts.explicitSsl)).digest('hex').slice(0, 16);
    return { ssl: opts.explicitSsl, sslFingerprint: fp };
  }

  const mode = (opts.sslMode ?? '').trim().toLowerCase();
  if (mode && !ALLOWED_PG_SSL_MODES.has(mode)) {
    throw new Error(
      `Unsupported PostgreSQL sslmode "${mode}": expected one of ${[...ALLOWED_PG_SSL_MODES].join(', ')}.`
    );
  }

  if (mode === 'disable') {
    return { ssl: false, sslFingerprint: 'mode:disable' };
  }
  if (mode === 'allow') {
    return { ssl: false, sslFingerprint: 'mode:allow' };
  }

  const certPath = opts.sslRootCert?.trim() || undefined;
  let ca: string | undefined;
  let caHash = 'noca';
  if (certPath) {
    try {
      ca = fs.readFileSync(certPath, 'utf8');
      caHash = createHash('sha256').update(ca).digest('hex').slice(0, 16);
    } catch (err) {
      throw new Error(
        `Failed to read PostgreSQL SSL root certificate at "${certPath}": ${redactPostgresError(err).message}`
      );
    }
  }

  if (!mode) {
    if (ca) {
      return {
        ssl: { ca, rejectUnauthorized: true },
        sslFingerprint: `mode:implicit-ca:${caHash}`,
      };
    }
    return { ssl: undefined, sslFingerprint: 'mode:none' };
  }

  if (mode === 'prefer' || mode === 'no-verify') {
    const tlsOpts: tls.ConnectionOptions = {
      ...(ca ? { ca } : {}),
      rejectUnauthorized: false,
    };
    return { ssl: tlsOpts, sslFingerprint: `mode:${mode}:${caHash}` };
  }

  if (mode === 'require') {
    if (ca) {
      const tlsOpts: tls.ConnectionOptions = {
        ca,
        rejectUnauthorized: true,
        checkServerIdentity: () => undefined,
      };
      return { ssl: tlsOpts, sslFingerprint: `mode:require-ca:${caHash}` };
    }
    return {
      ssl: { rejectUnauthorized: false },
      sslFingerprint: 'mode:require-noca',
    };
  }

  if (mode === 'verify-ca') {
    const tlsOpts: tls.ConnectionOptions = {
      ...(ca ? { ca } : {}),
      rejectUnauthorized: true,
      checkServerIdentity: () => undefined,
    };
    return { ssl: tlsOpts, sslFingerprint: `mode:verify-ca:${caHash}` };
  }

  // mode === 'verify-full'
  const tlsOpts: tls.ConnectionOptions = {
    ...(ca ? { ca } : {}),
    rejectUnauthorized: true,
  };
  return { ssl: tlsOpts, sslFingerprint: `mode:verify-full:${caHash}` };
}

export function resolvePostgresPoolMax(
  explicitMax?: number,
  env: NodeJS.ProcessEnv = process.env
): number {
  if (explicitMax !== undefined && Number.isFinite(explicitMax) && explicitMax >= 1) {
    return Math.trunc(explicitMax);
  }
  const raw = env.SPANNERCG_PG_POOL_MAX?.trim();
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed >= 1) {
      return Math.trunc(parsed);
    }
  }
  return DEFAULT_PG_POOL_MAX;
}

function hashSecretMaterial(material: string): string {
  return createHash('sha256').update(material).digest('hex').slice(0, 16);
}

/**
 * Decompose a PostgreSQL URL + options/env into a `PoolConfig` with discrete
 * `{ host, port, database, user, password, ssl, types }` fields.
 *
 * `connectionString` is NEVER populated on the returned `PoolConfig`.
 */
export function decomposePostgresPoolConfig(
  postgresUrl: string,
  opts: PostgresPoolOptions = {}
): DecomposedPostgresPoolConfig {
  const env = opts.env ?? process.env;
  const validated = validatePostgresUrl(postgresUrl);
  const { url: parsed, dummyHost } = parsePostgresWhatwgUrl(validated);

  const queryHost = parsed.searchParams.get('host')?.trim();
  const urlHost = dummyHost ? '' : parsed.hostname.replace(/^\[(.+)\]$/, '$1').trim();
  const host = queryHost || decodeURIComponent(urlHost) || '127.0.0.1';

  const portStr = parsed.port || parsed.searchParams.get('port')?.trim() || env.PGPORT?.trim() || '5432';
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid PostgreSQL port "${portStr}": expected an integer between 1 and 65535.`);
  }

  const rawPathDb = parsed.pathname.replace(/^\/+/, '');
  const database =
    (rawPathDb ? decodeURIComponent(rawPathDb) : '') ||
    parsed.searchParams.get('dbname')?.trim() ||
    env.PGDATABASE?.trim() ||
    'postgres';

  const user =
    (parsed.username ? decodeURIComponent(parsed.username) : '') ||
    parsed.searchParams.get('user')?.trim() ||
    env.PGUSER?.trim() ||
    'postgres';

  const sslMode =
    opts.sslMode ??
    parsed.searchParams.get('sslmode') ??
    env.PGSSLMODE ??
    undefined;
  const sslRootCert =
    opts.sslRootCert ??
    parsed.searchParams.get('sslrootcert') ??
    env.PGSSLROOTCERT ??
    undefined;

  const { ssl, sslFingerprint } = resolvePostgresSslConfig({
    sslMode,
    sslRootCert,
    explicitSsl: opts.ssl,
  });

  const passwordCmd = opts.passwordCommand?.trim() || env.SPANNERCG_POSTGRES_PASSWORD_CMD?.trim();
  let passwordField: PoolConfig['password'];
  let tokenCache: DynamicPasswordCache | null = null;
  let authFingerprint: string;

  if (opts.passwordProvider) {
    passwordField = opts.passwordProvider;
    authFingerprint = `provider:${hashSecretMaterial(String(opts.passwordProvider))}`;
  } else if (passwordCmd) {
    const cache = new DynamicPasswordCache(passwordCmd, {
      ttlMs: opts.passwordCacheTtlMs,
      timeoutMs: opts.passwordCommandTimeoutMs,
      env,
    });
    tokenCache = cache;
    passwordField = () => cache.getPassword();
    authFingerprint = `cmd:${hashSecretMaterial(passwordCmd)}`;
  } else {
    const queryPassword =
      parsed.searchParams.get('password') ??
      parsed.searchParams.get('passwd') ??
      parsed.searchParams.get('pwd') ??
      undefined;
    const staticPassword =
      parsed.password !== ''
        ? decodeURIComponent(parsed.password)
        : queryPassword !== undefined
          ? queryPassword
          : env.PGPASSWORD;
    passwordField = staticPassword;
    authFingerprint =
      staticPassword !== undefined ? `static:${hashSecretMaterial(staticPassword)}` : 'none';
  }

  const max = resolvePostgresPoolMax(opts.max, env);
  const idleTimeoutMillis = opts.idleTimeoutMillis ?? 30_000;
  const connectionTimeoutMillis = opts.connectionTimeoutMillis ?? 10_000;
  const allowExitOnIdle = opts.allowExitOnIdle ?? true;
  const applicationName = parsed.searchParams.get('application_name')?.trim() || 'spannercg';

  const poolConfig: PoolConfig = {
    host,
    port,
    database,
    user,
    ...(passwordField !== undefined ? { password: passwordField } : {}),
    ...(ssl !== undefined ? { ssl } : {}),
    max,
    idleTimeoutMillis,
    connectionTimeoutMillis,
    allowExitOnIdle,
    application_name: applicationName,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    types: createScopedPgTypes() as any,
  };

  const cacheKey = `${host}:${port}/${database}?u=${encodeURIComponent(user)}&a=${authFingerprint}&s=${sslFingerprint}&m=${max}`;
  return { poolConfig, cacheKey, tokenCache };
}

export function instrumentPostgresPool(pool: Pool, tokenCache: DynamicPasswordCache | null): Pool {
  pool.on('error', (err: unknown) => {
    if (isInvalidPasswordError(err)) {
      tokenCache?.invalidate();
    }
  });

  const origConnect = pool.connect.bind(pool) as {
    (): Promise<PoolClient>;
    (
      callback: (
        err: Error | undefined,
        client: PoolClient | undefined,
        done: (release?: unknown) => void
      ) => void
    ): void;
  };

  const wrappedConnect = ((
    cb?: (
      err: Error | undefined,
      client: PoolClient | undefined,
      done: (release?: unknown) => void
    ) => void
  ): Promise<PoolClient> | void => {
    if (typeof cb === 'function') {
      origConnect((err, client, done) => {
        if (!err) {
          cb(undefined, client, done);
          return;
        }
        if (tokenCache && isInvalidPasswordError(err)) {
          tokenCache.invalidate();
          origConnect((err2, client2, done2) => {
            if (err2) {
              if (isInvalidPasswordError(err2)) tokenCache.invalidate();
              cb(redactPostgresError(err2), undefined, done2);
              return;
            }
            cb(undefined, client2, done2);
          });
          return;
        }
        cb(redactPostgresError(err), undefined, done);
      });
      return;
    }

    return (async () => {
      try {
        return await origConnect();
      } catch (err) {
        if (tokenCache && isInvalidPasswordError(err)) {
          tokenCache.invalidate();
          try {
            return await origConnect();
          } catch (err2) {
            if (isInvalidPasswordError(err2)) tokenCache.invalidate();
            throw redactPostgresError(err2);
          }
        }
        throw redactPostgresError(err);
      }
    })();
  }) as Pool['connect'];

  pool.connect = wrappedConnect;

  const origQuery = pool.query.bind(pool) as (...args: unknown[]) => unknown;
  pool.query = ((...args: unknown[]) => {
    const lastArg = args[args.length - 1];
    if (typeof lastArg === 'function') {
      const userCb = lastArg as (err: Error | null, res?: unknown) => void;
      const nextArgs = [
        ...args.slice(0, -1),
        (err: unknown, res: unknown) => {
          if (err) {
            userCb(redactPostgresError(err));
            return;
          }
          userCb(null, res);
        },
      ];
      return origQuery(...nextArgs);
    }
    const resOrPromise = origQuery(...args);
    if (resOrPromise && typeof (resOrPromise as Promise<unknown>).catch === 'function') {
      return (resOrPromise as Promise<unknown>).catch((err: unknown) => {
        throw redactPostgresError(err);
      });
    }
    return resOrPromise;
  }) as Pool['query'];

  return pool;
}

/**
 * Create a standalone (unshared) `pg.Pool` with scoped `OID 20` number parsing,
 * decomposed URL parameters, SSL handling, dynamic password rotation, and error
 * redaction. Prefer {@link getSharedPostgresPool} in data-plane stores.
 */
export function createPostgresPool(
  postgresUrl: string,
  opts: PostgresPoolOptions = {}
): Pool {
  const { poolConfig, tokenCache } = decomposePostgresPoolConfig(postgresUrl, opts);
  const pool = new Pool(poolConfig);
  return instrumentPostgresPool(pool, tokenCache);
}

interface SharedPoolEntry {
  readonly pool: Pool;
  readonly tokenCache: DynamicPasswordCache | null;
}

const sharedPools = new Map<string, SharedPoolEntry>();

function isPoolUsable(pool: Pool): boolean {
  const state = pool as unknown as { ending?: boolean; ended?: boolean };
  return !state.ending && !state.ended;
}

/**
 * Acquire the process-wide shared singleton `pg.Pool` for the normalized
 * PostgreSQL connection coordinates (`REQ-PAR-01`).
 */
export function getSharedPostgresPool(
  postgresUrl: string,
  opts: PostgresPoolOptions = {}
): Pool {
  const { poolConfig, cacheKey, tokenCache } = decomposePostgresPoolConfig(postgresUrl, opts);
  const existing = sharedPools.get(cacheKey);
  if (existing && isPoolUsable(existing.pool)) {
    return existing.pool;
  }
  sharedPools.delete(cacheKey);
  const pool = instrumentPostgresPool(new Pool(poolConfig), tokenCache);
  sharedPools.set(cacheKey, { pool, tokenCache });
  return pool;
}

/**
 * Return the number of active shared `pg.Pool` singletons in this process.
 */
export function getActivePostgresPoolCount(): number {
  let count = 0;
  for (const [key, entry] of sharedPools.entries()) {
    if (isPoolUsable(entry.pool)) {
      count++;
    } else {
      sharedPools.delete(key);
    }
  }
  return count;
}

/**
 * Explicitly invalidate any cached dynamic password token for a shared pool.
 */
export function invalidatePostgresPoolPasswordCache(
  postgresUrl: string,
  opts: PostgresPoolOptions = {}
): void {
  const { cacheKey } = decomposePostgresPoolConfig(postgresUrl, opts);
  sharedPools.get(cacheKey)?.tokenCache?.invalidate();
}

/**
 * Close and evict a specific shared `pg.Pool` singleton.
 */
export async function closePostgresPool(
  postgresUrl: string,
  opts: PostgresPoolOptions = {}
): Promise<void> {
  const { cacheKey } = decomposePostgresPoolConfig(postgresUrl, opts);
  const entry = sharedPools.get(cacheKey);
  if (!entry) return;
  sharedPools.delete(cacheKey);
  if (isPoolUsable(entry.pool)) {
    await entry.pool.end().catch(() => undefined);
  }
}

/**
 * Close and clear every shared `pg.Pool` singleton in the current process.
 */
export async function closeAllPostgresPools(): Promise<void> {
  const entries = [...sharedPools.values()];
  sharedPools.clear();
  await Promise.all(
    entries.map(async ({ pool }) => {
      if (isPoolUsable(pool)) {
        await pool.end().catch(() => undefined);
      }
    })
  );
}

function buildBeginCommand(opts?: PgTransactionOptions): string {
  const parts = ['BEGIN'];
  if (opts?.isolationLevel) {
    switch (opts.isolationLevel) {
      case 'READ COMMITTED':
        parts.push('ISOLATION LEVEL READ COMMITTED');
        break;
      case 'REPEATABLE READ':
        parts.push('ISOLATION LEVEL REPEATABLE READ');
        break;
      case 'SERIALIZABLE':
        parts.push('ISOLATION LEVEL SERIALIZABLE');
        break;
    }
  }
  if (opts?.readOnly) {
    parts.push('READ ONLY');
  }
  return parts.join(' ');
}

/**
 * Execute `fn(client)` inside an explicit `BEGIN ... COMMIT` transaction block
 * (`REQ-AWS-02` PgBouncer / AWS RDS Proxy transaction-mode safe), guaranteeing
 * `ROLLBACK` on error, dead-socket eviction if `ROLLBACK` fails, credential
 * redaction on all thrown errors, and single `client.release()` in `finally`.
 */
export async function withPgTransaction<T>(
  pool: PgQueryablePool,
  fn: (client: PgTransactionClient) => Promise<T>,
  opts?: PgTransactionOptions
): Promise<T> {
  const client = await pool.connect();
  let releaseErr: Error | undefined;
  let began = false;
  try {
    await client.query(buildBeginCommand(opts));
    began = true;
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    if (began) {
      try {
        await client.query('ROLLBACK');
      } catch (rbErr) {
        releaseErr = redactPostgresError(rbErr);
      }
    } else {
      releaseErr = redactPostgresError(err);
    }
    throw redactPostgresError(err);
  } finally {
    client.release(releaseErr);
  }
}

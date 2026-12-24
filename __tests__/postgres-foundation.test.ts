/**
 * Unit Tests for Phase 1A PostgreSQL Foundation:
 *  - `src/backends/postgres/pg-ident.ts` (schema quoting, SQLi rejection, NUL stripping,
 *    UTF-8 byte clamping, credential redaction, URL validation, DDL template rendering)
 *  - `src/backends/postgres/pg-pool.ts` (scoped OID 20 parser, decomposed PoolConfig without
 *    `connectionString`, libpq `sslmode` + `PGSSLROOTCERT`, `DynamicPasswordCache`,
 *    shared pool lifecycle, and `withPgTransaction` commit/rollback/release invariants)
 *  - `src/db/connection-profile.ts` & `src/setup/global-config.ts` (`postgres` profile
 *    resolution and switch-safe non-secret `config.json` persistence)
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { types as pgGlobalTypes } from 'pg';
import {
  DEFAULT_PG_REGISTRY_SCHEMA,
  clampIndexedString,
  formatPostgresBackendLabel,
  quotePgIdent,
  quotePgSchema,
  redactPostgresError,
  redactPostgresUrl,
  renderPostgresGraphDdl,
  renderPostgresRegistryDdl,
  stripNullBytes,
  stripNullBytesNullable,
  stripPostgresUrlCredentials,
  toPgRegistrySchema,
  validatePostgresUrl,
} from '../src/backends/postgres/pg-ident';
import {
  DynamicPasswordCache,
  closeAllPostgresPools,
  closePostgresPool,
  createPostgresPool,
  createScopedPgTypes,
  decomposePostgresPoolConfig,
  getActivePostgresPoolCount,
  getSharedPostgresPool,
  instrumentPostgresPool,
  invalidatePostgresPoolPasswordCache,
  isInvalidPasswordError,
  resolvePostgresPoolMax,
  resolvePostgresSslConfig,
  withPgTransaction,
  type PgQueryablePool,
  type PgTransactionClient,
} from '../src/backends/postgres/pg-pool';
import {
  SpannerConfigError,
  formatSpannerBackendLabel,
  fromConnectionProfile,
  isOmniConfig,
  isPostgresConfig,
  parsePushWorkerProfile,
  resolveConnectionProfile,
  serializePushWorkerProfile,
  toConnectionProfile,
} from '../src/db/connection-profile';
import {
  globalConfigPath,
  readGlobalConfig,
  resolveGlobalDefault,
  writeConnectionProfile,
  writeGlobalConfig,
} from '../src/setup/global-config';

describe('pg-ident: schema & identifier quoting (REQ-SEC-01)', () => {
  it('accepts valid SpannerCG graph and registry schemas and wraps in double quotes', () => {
    expect(quotePgSchema('codegraph_registry')).toBe('"codegraph_registry"');
    expect(quotePgSchema('codegraph-registry')).toBe('"codegraph-registry"');
    expect(quotePgSchema('cg-acme-payments-123')).toBe('"cg-acme-payments-123"');
    const maxLenSchema = `cg-${'a'.repeat(60)}`;
    expect(quotePgSchema(maxLenSchema)).toBe(`"${maxLenSchema}"`);
  });

  it('rejects system schemas, public, uppercase, underscores in repo schemas, overlong names, and SQL injection payloads', () => {
    const hostileInputs = [
      '',
      'public',
      'pg_catalog',
      'pg_toast',
      'information_schema',
      'cg-',
      `cg-${'a'.repeat(61)}`,
      'cg-Acme',
      'cg-foo_bar',
      'cg-foo"; DROP SCHEMA public CASCADE; --',
      "cg-foo'; SELECT 1; --",
      'cg-foo\0bar',
      'cg-foo bar',
      'cg-foo.nodes',
      'cg-foo$1',
      'other-schema',
    ];
    for (const bad of hostileInputs) {
      expect(() => quotePgSchema(bad), `expected rejection for ${JSON.stringify(bad)}`).toThrow(
        /Invalid PostgreSQL schema identifier/
      );
    }
    expect(() => quotePgSchema(null as unknown as string)).toThrow(/Invalid PostgreSQL schema identifier/);
  });

  it('validates controlled identifiers via quotePgIdent and blocks pg_* / public', () => {
    expect(quotePgIdent('nodes')).toBe('"nodes"');
    expect(quotePgIdent('symbol_defs')).toBe('"symbol_defs"');
    expect(quotePgIdent('_internal_col_1')).toBe('"_internal_col_1"');

    for (const bad of ['', 'public', 'information_schema', 'pg_class', 'Nodes', 'my-table', 'nodes";--']) {
      expect(() => quotePgIdent(bad)).toThrow(/Invalid PostgreSQL identifier/);
    }
  });

  it('maps registryDatabase slugs deterministically via toPgRegistrySchema', () => {
    expect(toPgRegistrySchema()).toBe(DEFAULT_PG_REGISTRY_SCHEMA);
    expect(toPgRegistrySchema('')).toBe(DEFAULT_PG_REGISTRY_SCHEMA);
    expect(toPgRegistrySchema('   ')).toBe(DEFAULT_PG_REGISTRY_SCHEMA);
    expect(toPgRegistrySchema(null)).toBe(DEFAULT_PG_REGISTRY_SCHEMA);
    expect(toPgRegistrySchema('codegraph-registry')).toBe('codegraph_registry');
    expect(toPgRegistrySchema('codegraph_registry')).toBe('codegraph_registry');
    expect(toPgRegistrySchema('cg-cujreg-12345')).toBe('cg-cujreg-12345');
    expect(toPgRegistrySchema('acme_team_reg')).toBe('cg-reg-acme-team-reg');
    expect(toPgRegistrySchema(`reg-${'x'.repeat(58)}`).length).toBeLessThanOrEqual(63);

    for (const bad of ['public', 'information_schema', 'pg_catalog', 'pg-internal', 'UPPER', 'reg";DROP TABLE x;--']) {
      expect(() => toPgRegistrySchema(bad)).toThrow(/Invalid PostgreSQL registry schema slug/);
    }
  });
});

describe('pg-ident: NUL stripping & UTF-8 byte clamping (REQ-PAR-05)', () => {
  it('strips embedded NUL bytes without allocating on clean strings', () => {
    const clean = 'export function chargeCard() {}';
    expect(stripNullBytes(clean)).toBe(clean);
    expect(stripNullBytes('\0a\0b\0\0c\0')).toBe('abc');
    expect(stripNullBytesNullable(null)).toBeNull();
    expect(stripNullBytesNullable(undefined)).toBeNull();
    expect(stripNullBytesNullable('x\0y')).toBe('xy');
  });

  it('clamps UTF-8 byte length safely across 2-byte, 3-byte, and 4-byte codepoints without splitting characters', () => {
    expect(clampIndexedString('hello', 2000)).toBe('hello');
    expect(clampIndexedString('hello', 0)).toBe('');
    expect(clampIndexedString('hello', -5)).toBe('');
    expect(clampIndexedString('he\0llo', 5)).toBe('hello');

    // 2-byte Latin/Cyrillic ('é' = 2 bytes), 3-byte CJK ('漢' = 3 bytes), 4-byte emoji ('🚀' = 4 bytes)
    const mixed = 'aé漢🚀b'.repeat(20);
    for (let maxBytes = 1; maxBytes <= 45; maxBytes++) {
      const clamped = clampIndexedString(mixed, maxBytes);
      expect(Buffer.byteLength(clamped, 'utf8')).toBeLessThanOrEqual(maxBytes);
      // Round-tripping through Buffer UTF-8 must produce zero U+FFFD replacement characters
      expect(Buffer.from(clamped, 'utf8').toString('utf8')).toBe(clamped);
      expect(clamped.includes('\uFFFD')).toBe(false);
      if (clamped.length > 0) {
        const lastCode = clamped.charCodeAt(clamped.length - 1);
        expect(lastCode < 0xd800 || lastCode > 0xdbff).toBe(true);
      }
    }
  });
});

describe('pg-ident: secret redaction & URL helpers (REQ-SEC-02)', () => {
  it('redacts URI userinfo passwords, query password params, and libpq conninfo tokens', () => {
    expect(redactPostgresUrl('')).toBe('');
    expect(redactPostgresUrl('postgresql://cg_user:s3cr3tPass@db.internal:5432/spannercg')).toBe(
      'postgresql://cg_user:***@db.internal:5432/spannercg'
    );
    // Unencoded @ and : inside password before final @host
    expect(redactPostgresUrl('postgres://admin:p@ss:w0rd!@10.0.0.5:5432/cg')).toBe(
      'postgres://admin:***@10.0.0.5:5432/cg'
    );
    // Empty username with password
    expect(redactPostgresUrl('postgresql://:onlypass@localhost/cg')).toBe(
      'postgresql://:***@localhost/cg'
    );
    // Passwordless URL stays untouched
    expect(redactPostgresUrl('postgresql://cg_user@db.internal:5432/spannercg')).toBe(
      'postgresql://cg_user@db.internal:5432/spannercg'
    );
    // Query parameters & libpq key-value strings
    expect(
      redactPostgresUrl(
        'Failed connecting to postgresql://u:topsecret@h:5432/d?sslmode=require&password=qsecret&passwd=p2'
      )
    ).toBe('Failed connecting to postgresql://u:***@h:5432/d?sslmode=require&password=***&passwd=***');

    expect(
      redactPostgresUrl(`DSN error: host=127.0.0.1 user=cg password='my super secret' pwd="p2" passwd=p3 dbname=cg`)
    ).toBe('DSN error: host=127.0.0.1 user=cg password=*** pwd=*** passwd=*** dbname=cg');
  });

  it('redacts Error message, stack, detail, hint, cause, and non-Error values while preserving SQLSTATE code', () => {
    const inner = new Error('cause: postgresql://u:inner_pw@127.0.0.1:5432/db');
    const pgErr = Object.assign(
      new Error('auth failed for postgresql://u:outer_pw@127.0.0.1:5432/db'),
      {
        code: '28P01',
        severity: 'FATAL',
        detail: 'conn postgresql://u:detail_pw@127.0.0.1:5432/db',
        hint: 'check password=hint_pw',
        cause: inner,
      }
    );
    pgErr.stack = `Error: ${pgErr.message}\n    at connect (postgresql://u:stack_pw@127.0.0.1:5432/db)`;

    const safe = redactPostgresError(pgErr) as Error & {
      code?: string;
      severity?: string;
      detail?: string;
      hint?: string;
      cause?: Error;
    };
    expect(safe.code).toBe('28P01');
    expect(safe.severity).toBe('FATAL');
    expect(safe.message).not.toContain('outer_pw');
    expect(safe.message).toContain('postgresql://u:***@127.0.0.1:5432/db');
    expect(safe.stack).not.toContain('stack_pw');
    expect(safe.detail).toBe('conn postgresql://u:***@127.0.0.1:5432/db');
    expect(safe.hint).toBe('check password=***');
    expect(safe.cause?.message).toBe('cause: postgresql://u:***@127.0.0.1:5432/db');

    const fromStr = redactPostgresError('raw postgresql://u:str_pw@h/d');
    expect(fromStr.message).toBe('raw postgresql://u:***@h/d');

    const fromObj = redactPostgresError({ message: 'obj password=obj_pw', code: '08006' }) as Error & {
      code?: string;
    };
    expect(fromObj.message).toBe('obj password=***');
    expect(fromObj.code).toBe('08006');

    expect(redactPostgresError(404).message).toBe('404');
  });

  it('validates PostgreSQL URLs, strips credentials cleanly, and formats labels', () => {
    expect(validatePostgresUrl('  postgresql://u:p@db.example.com:5432/cg?sslmode=require  ')).toBe(
      'postgresql://u:p@db.example.com:5432/cg?sslmode=require'
    );
    expect(validatePostgresUrl('postgres://[::1]:5432/cg')).toBe('postgres://[::1]:5432/cg');
    expect(validatePostgresUrl('postgresql:///cg?host=/var/run/postgresql')).toBe(
      'postgresql:///cg?host=/var/run/postgresql'
    );

    expect(() => validatePostgresUrl('')).toThrow(/cannot be empty/);
    expect(() => validatePostgresUrl('http://localhost:5432/cg')).toThrow(/expected "postgresql:\/\/"/);
    expect(() => validatePostgresUrl('postgresql://u:secret_pw@/cg')).toThrow(/missing hostname/);
    try {
      validatePostgresUrl('postgresql://u:secret_pw@host:0/cg');
    } catch (e) {
      expect((e as Error).message).not.toContain('secret_pw');
      expect((e as Error).message).toMatch(/port must be between 1 and 65535/);
    }
    try {
      validatePostgresUrl('postgresql://u:secret_pw@host:99999/cg');
    } catch (e) {
      expect((e as Error).message).not.toContain('secret_pw');
      expect((e as Error).message).toMatch(/could not parse URI/);
    }
    expect(() => validatePostgresUrl('postgresql://u@host:5432/cg?sslmode=bogus')).toThrow(
      /Unsupported sslmode "bogus"/
    );
    expect(() => validatePostgresUrl('postgresql://[bad-ipv6')).toThrow(/could not parse URI/);

    expect(
      stripPostgresUrlCredentials(
        'postgresql://cg_app:s3cr3t@db.internal:5432/spannercg?sslmode=verify-full&password=p2&Pwd=p3'
      )
    ).toBe('postgresql://cg_app@db.internal:5432/spannercg?sslmode=verify-full');
    expect(stripPostgresUrlCredentials('')).toBe('');
    expect(stripPostgresUrlCredentials('http://u:p@host/db')).toBe('http://u:p@host/db');
    expect(stripPostgresUrlCredentials('postgresql://u:secret@[bad')).toBe('postgresql://u@[bad');

    expect(formatPostgresBackendLabel('postgresql://u:secret@db.internal:5432/spannercg')).toBe(
      'postgres @ db.internal:5432/spannercg'
    );
    expect(formatPostgresBackendLabel('postgresql://[::1]/cg')).toBe('postgres @ [::1]:5432/cg');
    expect(formatPostgresBackendLabel('postgresql:///cg?host=/var/run/postgresql')).toBe(
      'postgres @ /var/run/postgresql/cg'
    );
    expect(formatPostgresBackendLabel('')).toBe('postgres');
    expect(formatPostgresBackendLabel('not-a-url')).toBe('postgres');
  });

  it('renders schema-qualified graph and registry DDL templates with zero leftover placeholders', () => {
    const graphStmts = renderPostgresGraphDdl('cg-acme-service');
    expect(graphStmts.length).toBeGreaterThanOrEqual(15);
    expect(graphStmts[0]).toBe('CREATE SCHEMA IF NOT EXISTS "cg-acme-service"');
    expect(graphStmts.some((s) => s.includes('"cg-acme-service".nodes'))).toBe(true);
    expect(graphStmts.some((s) => s.includes('idx_nodes_search_tsv'))).toBe(true);
    expect(graphStmts.every((s) => !s.includes('__PG_SCHEMA__'))).toBe(true);

    const regStmts = renderPostgresRegistryDdl('codegraph-registry');
    expect(regStmts.length).toBeGreaterThanOrEqual(10);
    expect(regStmts[0]).toBe('CREATE SCHEMA IF NOT EXISTS "codegraph_registry"');
    expect(regStmts.some((s) => s.includes('"codegraph_registry".repos'))).toBe(true);
    expect(regStmts.every((s) => !s.includes('__PG_SCHEMA__'))).toBe(true);

    expect(() => renderPostgresGraphDdl('public')).toThrow(/Invalid PostgreSQL schema identifier/);
  });
});

describe('connection-profile & global-config: postgres backend seams (REQ-ISO-01, REQ-SEC-02)', () => {
  let configHome: string;

  beforeEach(() => {
    configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-prof-'));
  });

  afterEach(() => {
    fs.rmSync(configHome, { recursive: true, force: true });
  });

  const makeEnv = (extra: Record<string, string | undefined> = {}): NodeJS.ProcessEnv => ({
    XDG_CONFIG_HOME: configHome,
    APPDATA: configHome,
    ...extra,
  });

  it('resolves postgres profile from SPANNERCG_BACKEND, SPANNERCG_SPANNER_BACKEND, and SPANNERCG_POSTGRES_URL', () => {
    const url = 'postgresql://cg_app:secret@127.0.0.1:5432/spannercg';

    expect(
      resolveConnectionProfile(
        makeEnv({
          SPANNERCG_BACKEND: 'postgres',
          SPANNERCG_POSTGRES_URL: url,
          SPANNERCG_REGISTRY_DATABASE: 'cg-custom-reg',
        })
      )
    ).toEqual({
      source: 'env',
      registryDatabase: 'cg-custom-reg',
      profile: {
        backend: 'postgres',
        postgresUrl: url,
        project: 'postgres',
        instance: 'postgres',
      },
    });

    expect(
      resolveConnectionProfile(
        makeEnv({
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_POSTGRES_URL: url,
        })
      )
    ).toEqual({
      source: 'env',
      profile: {
        backend: 'postgres',
        postgresUrl: url,
        project: 'postgres',
        instance: 'postgres',
      },
    });

    // SPANNERCG_POSTGRES_URL alone selects postgres backend
    expect(resolveConnectionProfile(makeEnv({ SPANNERCG_POSTGRES_URL: url }))).toEqual({
      source: 'env',
      profile: {
        backend: 'postgres',
        postgresUrl: url,
        project: 'postgres',
        instance: 'postgres',
      },
    });
  });

  it('fails closed on invalid or conflicting postgres environment combinations', () => {
    const url = 'postgresql://cg_app@127.0.0.1:5432/spannercg';
    expect(() =>
      resolveConnectionProfile(makeEnv({ SPANNERCG_BACKEND: 'postgres' }))
    ).toThrow(SpannerConfigError);

    expect(() =>
      resolveConnectionProfile(
        makeEnv({
          SPANNERCG_SPANNER_BACKEND: 'cloud',
          SPANNERCG_BACKEND: 'postgres',
          SPANNERCG_POSTGRES_URL: url,
        })
      )
    ).toThrow(/Conflicting/);

    expect(() =>
      resolveConnectionProfile(makeEnv({ SPANNERCG_BACKEND: 'mysql' }))
    ).toThrow(/Invalid SPANNERCG_SPANNER_BACKEND="mysql"/);

    expect(() =>
      resolveConnectionProfile(
        makeEnv({
          SPANNERCG_BACKEND: 'postgres',
          SPANNERCG_POSTGRES_URL: url,
          SPANNERCG_SPANNER_ENDPOINT: 'localhost:15000',
        })
      )
    ).toThrow(/SPANNERCG_SPANNER_ENDPOINT/);

    expect(() =>
      resolveConnectionProfile(
        makeEnv({
          SPANNERCG_BACKEND: 'postgres',
          SPANNERCG_POSTGRES_URL: url,
          SPANNERCG_SPANNER_PROJECT: 'gcp-proj',
        })
      )
    ).toThrow(/fixed project "postgres"/);

    expect(() =>
      resolveConnectionProfile(
        makeEnv({
          SPANNERCG_BACKEND: 'postgres',
          SPANNERCG_POSTGRES_URL: url,
          SPANNERCG_SPANNER_INSTANCE: 'gcp-inst',
        })
      )
    ).toThrow(/fixed instance "postgres"/);
  });

  it('persists non-secret postgres coordinates in config.json and switches cleanly across cloud/omni/postgres', () => {
    const env = makeEnv();
    const secretUrl =
      'postgresql://cg_writer:SUPER_SECRET_PW@rds.acme.internal:5432/spannercg?sslmode=require&password=QUERY_SECRET';

    // Start with cloud
    writeConnectionProfile({ backend: 'cloud', project: 'p1', instance: 'i1' }, { registryDatabase: 'reg1' }, env);

    // Switch to postgres: secrets MUST be stripped on disk and cloud keys cleared
    writeConnectionProfile(
      {
        backend: 'postgres',
        postgresUrl: secretUrl,
        project: 'postgres',
        instance: 'postgres',
      },
      {},
      env
    );

    const rawOnDisk = fs.readFileSync(globalConfigPath(env), 'utf8');
    expect(rawOnDisk).not.toContain('SUPER_SECRET_PW');
    expect(rawOnDisk).not.toContain('QUERY_SECRET');
    expect(JSON.parse(rawOnDisk)).toEqual({
      backend: 'postgres',
      postgresUrl: 'postgresql://cg_writer@rds.acme.internal:5432/spannercg?sslmode=require',
      registryDatabase: 'reg1',
    });

    expect(readGlobalConfig(env)).toEqual({
      backend: 'postgres',
      postgresUrl: 'postgresql://cg_writer@rds.acme.internal:5432/spannercg?sslmode=require',
      registryDatabase: 'reg1',
    });

    expect(resolveConnectionProfile(env)).toEqual({
      source: 'file',
      registryDatabase: 'reg1',
      profile: {
        backend: 'postgres',
        postgresUrl: 'postgresql://cg_writer@rds.acme.internal:5432/spannercg?sslmode=require',
        project: 'postgres',
        instance: 'postgres',
      },
    });

    expect(resolveGlobalDefault(env)).toEqual({
      backend: 'postgres',
      project: undefined,
      instance: undefined,
      registryDatabase: 'reg1',
      endpoint: undefined,
      postgresUrl: 'postgresql://cg_writer@rds.acme.internal:5432/spannercg?sslmode=require',
    });

    expect(
      resolveGlobalDefault(
        makeEnv({ SPANNERCG_POSTGRES_URL: 'postgresql://env_user:ENV_SECRET@pg.env:5432/db' })
      ).postgresUrl
    ).toBe('postgresql://env_user@pg.env:5432/db');

    // Switch to omni -> clears postgresUrl
    writeConnectionProfile(
      { backend: 'omni', endpoint: '127.0.0.1:15000', project: 'default', instance: 'default' },
      {},
      env
    );
    expect(readGlobalConfig(env).postgresUrl).toBeUndefined();

    // Switch back to postgres via writeGlobalConfig, then implicit cloud instance write -> clears postgresUrl & backend
    writeGlobalConfig({ backend: 'postgres', postgresUrl: secretUrl }, env);
    writeGlobalConfig({ instance: 'cloud-inst-2' }, env);
    expect(readGlobalConfig(env)).toEqual({
      instance: 'cloud-inst-2',
      registryDatabase: 'reg1',
    });
  });

  it('rejects malformed postgres config.json entries and validates to/fromConnectionProfile & worker round-trip', () => {
    const env = makeEnv();
    const writeRaw = (obj: object) => {
      const dir = path.dirname(globalConfigPath(env));
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(globalConfigPath(env), JSON.stringify(obj));
    };

    writeRaw({ postgresUrl: 'postgresql://u@localhost:5432/db' });
    expect(() => resolveConnectionProfile(env)).toThrow(/"postgresUrl" is set without "backend": "postgres"/);

    writeRaw({ backend: 'postgres' });
    expect(() => resolveConnectionProfile(env)).toThrow(/"postgresUrl" is required/);

    writeRaw({ backend: 'postgres', postgresUrl: 'postgresql://u@h/d', endpoint: 'localhost:15000' });
    expect(() => resolveConnectionProfile(env)).toThrow(/"endpoint" cannot be combined/);

    writeRaw({ backend: 'postgres', postgresUrl: 'postgresql://u@h/d', project: 'bad-proj' });
    expect(() => resolveConnectionProfile(env)).toThrow(/project "bad-proj" must be omitted or "postgres"/);

    writeRaw({ backend: 'mysql', instance: 'i1' });
    expect(() => resolveConnectionProfile(env)).toThrow(/Invalid backend "mysql"/);

    expect(() => toConnectionProfile({ backend: 'mysql' as never })).toThrow(/Invalid Spanner backend/);
    expect(() => parsePushWorkerProfile('[]')).toThrow(/expected a JSON object/);
    expect(() => parsePushWorkerProfile(JSON.stringify({ backend: 'mysql' }))).toThrow(/Invalid backend/);

    const prof = toConnectionProfile({
      backend: 'postgres',
      postgresUrl: 'postgresql://u:secret@db.internal:5432/cg',
    });
    expect(prof).toEqual({
      backend: 'postgres',
      postgresUrl: 'postgresql://u:secret@db.internal:5432/cg',
      project: 'postgres',
      instance: 'postgres',
    });
    expect(isPostgresConfig(prof)).toBe(true);
    expect(isOmniConfig(prof)).toBe(false);
    expect(formatSpannerBackendLabel(prof)).toBe('postgres @ db.internal:5432/cg');
    expect(
      formatSpannerBackendLabel({ backend: 'postgres', postgresUrl: 'not-a-valid-url' })
    ).toBe('postgres');
    expect(formatSpannerBackendLabel({ backend: 'postgres' })).toBe('postgres');

    const flat = fromConnectionProfile(prof, 'cg-repo-1');
    expect(flat).toEqual({
      backend: 'postgres',
      gcpProjectId: 'postgres',
      instance: 'postgres',
      database: 'cg-repo-1',
      postgresUrl: 'postgresql://u:secret@db.internal:5432/cg',
    });
    expect(toConnectionProfile(flat)).toEqual(prof);

    const workerPayload = serializePushWorkerProfile(prof);
    expect(parsePushWorkerProfile(workerPayload)).toEqual(prof);

    expect(() => toConnectionProfile({ postgresUrl: 'postgresql://u@h/d' })).toThrow(
      /requires backend: "postgres"/
    );
    expect(() =>
      toConnectionProfile({
        backend: 'postgres',
        postgresUrl: 'postgresql://u@h/d',
        endpoint: 'localhost:15000',
      })
    ).toThrow(/cannot be combined/);
    expect(() =>
      toConnectionProfile({
        backend: 'postgres',
        postgresUrl: 'postgresql://u@h/d',
        project: 'p1',
      })
    ).toThrow(/fixed project "postgres"/);
    expect(() =>
      toConnectionProfile({
        backend: 'postgres',
        postgresUrl: 'postgresql://u@h/d',
        instance: 'i1',
      })
    ).toThrow(/fixed instance "postgres"/);
    expect(() => toConnectionProfile({ backend: 'postgres' })).toThrow(/requires "postgresUrl"/);
  });
});

describe('pg-pool: unit config decomposition, SSL modes, dynamic token cache & transaction safety', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-pool-unit-'));
  });

  afterEach(async () => {
    await closeAllPostgresPools();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('creates pool-scoped OID 20 -> number parser without mutating global pg.types', () => {
    const globalBefore = pgGlobalTypes.getTypeParser(20, 'text');
    const scoped = createScopedPgTypes();
    expect(scoped.getTypeParser(20, 'text')('9007199254740991')).toBe(9007199254740991);
    expect(scoped.getTypeParser(20)('42')).toBe(42);
    // Binary format & non-INT8 OIDs fall through to global pg.types
    expect(scoped.getTypeParser(20, 'binary')).toBe(pgGlobalTypes.getTypeParser(20, 'binary'));
    expect(scoped.getTypeParser(25, 'text')).toBe(pgGlobalTypes.getTypeParser(25, 'text'));
    expect(pgGlobalTypes.getTypeParser(20, 'text')).toBe(globalBefore);
    expect(pgGlobalTypes.getTypeParser(20, 'text')('42')).toBe('42');
  });

  it('decomposes PostgreSQL URLs without ever passing connectionString into PoolConfig', () => {
    const caPath = path.join(tmpDir, 'rds-ca.pem');
    fs.writeFileSync(caPath, '-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n');

    const { poolConfig, tokenCache } = decomposePostgresPoolConfig(
      'postgresql://cg_user:my_pass@[::1]:5433/spannercg?sslmode=verify-full&application_name=cg_test',
      {
        sslRootCert: caPath,
        max: 12,
      }
    );

    expect('connectionString' in poolConfig).toBe(false);
    expect(tokenCache).toBeNull();
    expect(poolConfig.host).toBe('::1');
    expect(poolConfig.port).toBe(5433);
    expect(poolConfig.database).toBe('spannercg');
    expect(poolConfig.user).toBe('cg_user');
    expect(poolConfig.password).toBe('my_pass');
    expect(poolConfig.max).toBe(12);
    expect(poolConfig.application_name).toBe('cg_test');
    expect(poolConfig.ssl).toEqual({
      ca: expect.stringContaining('FAKECA'),
      rejectUnauthorized: true,
    });

    // Environment fallbacks (PGPORT, PGDATABASE, PGUSER, PGPASSWORD, SPANNERCG_PG_POOL_MAX)
    const envDecomp = decomposePostgresPoolConfig('postgresql://db.internal', {
      env: {
        PGPORT: '6432',
        PGDATABASE: 'env_db',
        PGUSER: 'env_user',
        PGPASSWORD: 'env_password',
        SPANNERCG_PG_POOL_MAX: '24',
      },
    });
    expect(envDecomp.poolConfig.host).toBe('db.internal');
    expect(envDecomp.poolConfig.port).toBe(6432);
    expect(envDecomp.poolConfig.database).toBe('env_db');
    expect(envDecomp.poolConfig.user).toBe('env_user');
    expect(envDecomp.poolConfig.password).toBe('env_password');
    expect(envDecomp.poolConfig.max).toBe(24);

    expect(() =>
      decomposePostgresPoolConfig('postgresql://db.internal', { env: { PGPORT: '99999' } })
    ).toThrow(/Invalid PostgreSQL port/);
    expect(resolvePostgresPoolMax(undefined, { SPANNERCG_PG_POOL_MAX: 'not-a-num' })).toBe(16);
  });

  it('handles every libpq sslmode + PGSSLROOTCERT combination accurately', () => {
    const caPath = path.join(tmpDir, 'ca.pem');
    const caPem = '-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n';
    fs.writeFileSync(caPath, caPem);

    expect(resolvePostgresSslConfig({ explicitSsl: false }).ssl).toBe(false);
    expect(resolvePostgresSslConfig({ explicitSsl: { rejectUnauthorized: false } }).ssl).toEqual({
      rejectUnauthorized: false,
    });
    expect(resolvePostgresSslConfig({}).ssl).toBeUndefined();
    expect(resolvePostgresSslConfig({ sslRootCert: caPath }).ssl).toEqual({
      ca: caPem,
      rejectUnauthorized: true,
    });
    expect(resolvePostgresSslConfig({ sslMode: 'disable', sslRootCert: caPath }).ssl).toBe(false);
    expect(resolvePostgresSslConfig({ sslMode: 'allow' }).ssl).toBe(false);
    expect(resolvePostgresSslConfig({ sslMode: 'prefer' }).ssl).toEqual({
      rejectUnauthorized: false,
    });
    expect(resolvePostgresSslConfig({ sslMode: 'no-verify', sslRootCert: caPath }).ssl).toEqual({
      ca: caPem,
      rejectUnauthorized: false,
    });
    expect(resolvePostgresSslConfig({ sslMode: 'require' }).ssl).toEqual({
      rejectUnauthorized: false,
    });

    const reqWithCa = resolvePostgresSslConfig({ sslMode: 'require', sslRootCert: caPath })
      .ssl as { ca: string; rejectUnauthorized: boolean; checkServerIdentity?: () => undefined };
    expect(reqWithCa.ca).toBe(caPem);
    expect(reqWithCa.rejectUnauthorized).toBe(true);
    expect(reqWithCa.checkServerIdentity?.()).toBeUndefined();

    const verifyCa = resolvePostgresSslConfig({ sslMode: 'verify-ca', sslRootCert: caPath })
      .ssl as { ca: string; rejectUnauthorized: boolean; checkServerIdentity?: () => undefined };
    expect(verifyCa.ca).toBe(caPem);
    expect(verifyCa.rejectUnauthorized).toBe(true);
    expect(verifyCa.checkServerIdentity?.()).toBeUndefined();

    expect(resolvePostgresSslConfig({ sslMode: 'verify-full', sslRootCert: caPath }).ssl).toEqual({
      ca: caPem,
      rejectUnauthorized: true,
    });

    expect(() => resolvePostgresSslConfig({ sslMode: 'invalid-mode' })).toThrow(
      /Unsupported PostgreSQL sslmode/
    );
    expect(() =>
      resolvePostgresSslConfig({ sslMode: 'verify-full', sslRootCert: path.join(tmpDir, 'missing.pem') })
    ).toThrow(/Failed to read PostgreSQL SSL root certificate/);
  });

  it('caches and single-flights DynamicPasswordCache commands, invalidates on demand, and scrubs failures', async () => {
    const countFile = path.join(tmpDir, 'count');
    const tokFile = path.join(tmpDir, 'token');
    fs.writeFileSync(countFile, '0');
    fs.writeFileSync(tokFile, 'rds_token_v1\n');

    const cmd = `c=$(cat "${countFile}"); echo $((c + 1)) > "${countFile}"; cat "${tokFile}"`;
    const cache = new DynamicPasswordCache(cmd, { ttlMs: 60_000, timeoutMs: 5_000 });
    expect(cache.hasCachedToken()).toBe(false);

    // 4 concurrent calls -> single-flight executes shell command only ONCE
    const [t1, t2, t3, t4] = await Promise.all([
      cache.getPassword(),
      cache.getPassword(),
      cache.getPassword(),
      cache.getPassword(),
    ]);
    expect([t1, t2, t3, t4]).toEqual(['rds_token_v1', 'rds_token_v1', 'rds_token_v1', 'rds_token_v1']);
    expect(cache.hasCachedToken()).toBe(true);
    expect(fs.readFileSync(countFile, 'utf8').trim()).toBe('1');

    // Subsequent call within TTL hits cache without spawning shell
    expect(await cache.getPassword()).toBe('rds_token_v1');
    expect(fs.readFileSync(countFile, 'utf8').trim()).toBe('1');

    // Invalidate forces re-execution
    fs.writeFileSync(tokFile, 'rds_token_v2\n');
    cache.invalidate();
    expect(cache.hasCachedToken()).toBe(false);
    expect(await cache.getPassword()).toBe('rds_token_v2');
    expect(fs.readFileSync(countFile, 'utf8').trim()).toBe('2');

    // Empty output fails closed
    const emptyCache = new DynamicPasswordCache('printf "   \\n"', { ttlMs: 1_000 });
    await expect(emptyCache.getPassword()).rejects.toThrow(/empty stdout/);

    // Command error scrubs embedded Postgres credentials
    const errCache = new DynamicPasswordCache(
      'echo "failed for postgresql://u:leaked_secret@db.internal:5432/cg" >&2; exit 1',
      { env: { ...process.env, SPANNERCG_PG_PASSWORD_TTL_MS: '5000' } }
    );
    await expect(errCache.getPassword()).rejects.toSatisfy((err: Error) => {
      return !err.message.includes('leaked_secret') && err.message.includes('postgresql://u:***@');
    });

    expect(isInvalidPasswordError({ code: '28P01' })).toBe(true);
    expect(isInvalidPasswordError({ code: '23505' })).toBe(false);
    expect(isInvalidPasswordError(null)).toBe(false);
  });

  it('manages shared singleton pg.Pool registry lifecycle cleanly without open sockets', async () => {
    const urlA = 'postgresql://u:p1@127.0.0.1:5432/db_a';
    const urlB = 'postgresql://u:p1@127.0.0.1:5432/db_b';

    const p1 = getSharedPostgresPool(urlA, { passwordCommand: 'echo tok' });
    const p2 = getSharedPostgresPool(urlA, { passwordCommand: 'echo tok' });
    const p3 = getSharedPostgresPool(urlB, { passwordProvider: () => 'tok' });
    expect(p1).toBe(p2);
    expect(p1).not.toBe(p3);
    expect(getActivePostgresPoolCount()).toBe(2);

    invalidatePostgresPoolPasswordCache(urlA, { passwordCommand: 'echo tok' });
    await closePostgresPool(urlA, { passwordCommand: 'echo tok' });
    expect(getActivePostgresPoolCount()).toBe(1);

    const standalone = createPostgresPool(urlA);
    await standalone.end();

    // Manually ending a shared pool marks it unusable so getActivePostgresPoolCount prunes it
    await p3.end();
    expect(getActivePostgresPoolCount()).toBe(0);

    await closePostgresPool('postgresql://u@127.0.0.1:5432/never_opened');
    await closeAllPostgresPools();
    expect(getActivePostgresPoolCount()).toBe(0);
  });

  it('instrumentPostgresPool handles 28P01 cache invalidation, single retry, and credential redaction in both Promise and callback modes', async () => {
    const { EventEmitter } = await import('node:events');
    const tokFile = path.join(tmpDir, 'inst-tok');
    fs.writeFileSync(tokFile, 'tok_initial');
    const cache = new DynamicPasswordCache(`cat "${tokFile}"`, { ttlMs: 60_000 });

    const makeMockPool = (outcomes: Array<Error | 'ok'>, queryError?: Error) => {
      let idx = 0;
      const emitter = new EventEmitter() as unknown as import('../src/backends/postgres/pg-pool').Pool;
      const fakeClient = { release: () => undefined } as unknown as import('../src/backends/postgres/pg-pool').PoolClient;

      emitter.connect = ((cb?: (err?: Error, client?: unknown, done?: () => void) => void) => {
        const next = outcomes[idx++] ?? 'ok';
        if (typeof cb === 'function') {
          if (next === 'ok') cb(undefined, fakeClient, () => undefined);
          else cb(next, undefined, () => undefined);
          return;
        }
        if (next === 'ok') return Promise.resolve(fakeClient);
        return Promise.reject(next);
      }) as typeof emitter.connect;

      emitter.query = ((...args: unknown[]) => {
        const last = args[args.length - 1];
        if (typeof last === 'function') {
          const cb = last as (err: Error | null, res?: unknown) => void;
          if (queryError) cb(queryError);
          else cb(null, { rows: [{ ok: 1 }] });
          return;
        }
        if (queryError) return Promise.reject(queryError);
        return Promise.resolve({ rows: [{ ok: 1 }] });
      }) as typeof emitter.query;

      return instrumentPostgresPool(emitter, cache);
    };

    const mk28P01 = (secret: string) =>
      Object.assign(new Error(`auth failed postgresql://u:${secret}@127.0.0.1:5432/db`), {
        code: '28P01',
      });

    // 1. Background idle client 28P01 error invalidates cache
    await cache.getPassword();
    expect(cache.hasCachedToken()).toBe(true);
    const pIdle = makeMockPool(['ok']);
    pIdle.emit('error', mk28P01('idle_secret'));
    expect(cache.hasCachedToken()).toBe(false);
    pIdle.emit('error', new Error('non-auth socket reset'));

    // 2. Promise connect: 28P01 on first attempt -> invalidates cache & succeeds on retry
    await cache.getPassword();
    const pPromRetry = makeMockPool([mk28P01('s1'), 'ok']);
    expect(await pPromRetry.connect()).toBeDefined();
    expect(cache.hasCachedToken()).toBe(false);

    // 3. Promise connect: 28P01 on both attempts -> throws redacted 28P01
    await cache.getPassword();
    const pPromFail = makeMockPool([mk28P01('s1'), mk28P01('s2')]);
    await expect(pPromFail.connect()).rejects.toSatisfy(
      (e: Error & { code?: string }) => e.code === '28P01' && !e.message.includes('s2')
    );

    // 4. Promise connect: non-28P01 error -> throws redacted error without retry
    const pPromOther = makeMockPool([new Error('ECONNREFUSED postgresql://u:s3@127.0.0.1:5432/db')]);
    await expect(pPromOther.connect()).rejects.toSatisfy((e: Error) => !e.message.includes('s3'));

    // 5. Callback connect: ok, 28P01->ok, 28P01->28P01, and non-28P01
    const cbCall = (p: ReturnType<typeof makeMockPool>) =>
      new Promise<unknown>((resolve, reject) => {
        p.connect((err, client) => (err ? reject(err) : resolve(client)));
      });
    expect(await cbCall(makeMockPool(['ok']))).toBeDefined();
    await cache.getPassword();
    expect(await cbCall(makeMockPool([mk28P01('cb1'), 'ok']))).toBeDefined();
    await expect(cbCall(makeMockPool([mk28P01('cb2'), mk28P01('cb3')]))).rejects.toSatisfy(
      (e: Error) => !e.message.includes('cb3')
    );
    await expect(
      cbCall(makeMockPool([new Error('net fail postgresql://u:cb4@127.0.0.1:5432/db')]))
    ).rejects.toSatisfy((e: Error) => !e.message.includes('cb4'));

    // 6. pool.query Promise & callback success and redacted error paths
    const pQueryOk = makeMockPool(['ok']);
    expect((await pQueryOk.query('SELECT 1')).rows).toEqual([{ ok: 1 }]);
    const cbQueryOk = await new Promise<unknown>((resolve, reject) => {
      pQueryOk.query('SELECT 1', (err: Error | null, res?: unknown) => (err ? reject(err) : resolve(res)));
    });
    expect(cbQueryOk).toEqual({ rows: [{ ok: 1 }] });

    const pQueryErr = makeMockPool(
      ['ok'],
      new Error('query failed postgresql://u:q_secret@127.0.0.1:5432/db')
    );
    await expect(pQueryErr.query('SELECT 1')).rejects.toSatisfy(
      (e: Error) => !e.message.includes('q_secret')
    );
    await expect(
      new Promise<unknown>((resolve, reject) => {
        pQueryErr.query('SELECT 1', (err: Error | null, res?: unknown) =>
          err ? reject(err) : resolve(res)
        );
      })
    ).rejects.toSatisfy((e: Error) => !e.message.includes('q_secret'));
  });

  it('executes withPgTransaction commit, rollback, dead-socket eviction, and guaranteed client.release()', async () => {
    const makeFakePool = (opts?: { failBegin?: boolean; failRollback?: boolean }) => {
      const executed: string[] = [];
      let releasedCount = 0;
      let releasedWithErr: Error | boolean | undefined;

      const client: PgTransactionClient = {
        async query(text: string) {
          executed.push(text);
          if (opts?.failBegin && text.startsWith('BEGIN')) {
            throw new Error('BEGIN failed postgresql://u:begin_pw@127.0.0.1:5432/db');
          }
          if (opts?.failRollback && text === 'ROLLBACK') {
            throw new Error('socket broken postgresql://u:rb_pw@127.0.0.1:5432/db');
          }
          return { rows: [], rowCount: 0, command: text, oid: 0, fields: [] };
        },
        release(err?: Error | boolean) {
          releasedCount++;
          releasedWithErr = err;
        },
      };

      const pool: PgQueryablePool = {
        async connect() {
          return client;
        },
      };

      return { pool, executed, getReleasedCount: () => releasedCount, getReleasedErr: () => releasedWithErr };
    };

    // 1. Successful SERIALIZABLE READ ONLY transaction commits and releases cleanly
    const ok = makeFakePool();
    const val = await withPgTransaction(
      ok.pool,
      async (c) => {
        await c.query('SELECT 1');
        return 99;
      },
      { isolationLevel: 'SERIALIZABLE', readOnly: true }
    );
    expect(val).toBe(99);
    expect(ok.executed).toEqual(['BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY', 'SELECT 1', 'COMMIT']);
    expect(ok.getReleasedCount()).toBe(1);
    expect(ok.getReleasedErr()).toBeUndefined();

    // Also cover READ COMMITTED and REPEATABLE READ options
    const rc = makeFakePool();
    await withPgTransaction(rc.pool, async () => 'ok', { isolationLevel: 'READ COMMITTED' });
    expect(rc.executed[0]).toBe('BEGIN ISOLATION LEVEL READ COMMITTED');
    const rr = makeFakePool();
    await withPgTransaction(rr.pool, async () => 'ok', { isolationLevel: 'REPEATABLE READ' });
    expect(rr.executed[0]).toBe('BEGIN ISOLATION LEVEL REPEATABLE READ');

    // 2. Callback error triggers ROLLBACK, redacts error, and releases healthy socket without eviction error
    const logicalFail = makeFakePool();
    await expect(
      withPgTransaction(logicalFail.pool, async () => {
        throw new Error('fencing conflict postgresql://u:tx_secret@127.0.0.1:5432/db');
      })
    ).rejects.toSatisfy((err: Error) => {
      return !err.message.includes('tx_secret') && err.message.includes('postgresql://u:***@');
    });
    expect(logicalFail.executed).toEqual(['BEGIN', 'ROLLBACK']);
    expect(logicalFail.getReleasedCount()).toBe(1);
    expect(logicalFail.getReleasedErr()).toBeUndefined();

    // 3. Broken socket where ROLLBACK also throws evicts dead client via client.release(releaseErr)
    const brokenSock = makeFakePool({ failRollback: true });
    await expect(
      withPgTransaction(brokenSock.pool, async () => {
        throw new Error('connection reset');
      })
    ).rejects.toThrow('connection reset');
    expect(brokenSock.executed).toEqual(['BEGIN', 'ROLLBACK']);
    expect(brokenSock.getReleasedCount()).toBe(1);
    expect(brokenSock.getReleasedErr()).toBeInstanceOf(Error);
    expect((brokenSock.getReleasedErr() as Error).message).not.toContain('rb_pw');

    // 4. Failure on BEGIN itself still releases client once with redacted error
    const beginFail = makeFakePool({ failBegin: true });
    await expect(withPgTransaction(beginFail.pool, async () => 'never')).rejects.toSatisfy(
      (err: Error) => !err.message.includes('begin_pw')
    );
    expect(beginFail.executed).toEqual(['BEGIN']);
    expect(beginFail.getReleasedCount()).toBe(1);
    expect(beginFail.getReleasedErr()).toBeInstanceOf(Error);
  });
});

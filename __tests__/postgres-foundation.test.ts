/**
 * Unit Tests for Phase 1A PostgreSQL Foundation:
 *  - `src/backends/postgres/pg-ident.ts` (disjoint schema quoting, SQLi rejection, NUL stripping,
 *    UTF-8 byte clamping, greedy URI/libpq credential redaction, ReDoS & AggregateError guards,
 *    fail-closed URL credential stripping, DDL template rendering)
 *  - `src/backends/postgres/pg-pool.ts` (scoped OID 20 parser, decomposed PoolConfig without
 *    `connectionString`, libpq `sslmode` + `verify-ca` CA enforcement + `prefer`/`allow` fallback,
 *    `DynamicPasswordCache` zero-secret-leak failures, `28P01` & `28000` auth retry, shared pool
 *    lifecycle, and `withPgTransaction` commit/rollback/`COMMIT->ROLLBACK` abort detection)
 *  - `src/db/connection-profile.ts`, `src/setup/global-config.ts`, `src/db/spanner-store.ts`,
 *    `src/registry/registry-store.ts`, & `src/db/spanner-preflight.ts` (`postgres` profile
 *    resolution, switch-safe non-secret `config.json` persistence, and fail-closed zero-GCP-egress
 *    guards)
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { types as pgGlobalTypes } from 'pg';
import {
  DEFAULT_PG_REGISTRY_SCHEMA,
  PG_GRAPH_SCHEMA_RE,
  PG_REGISTRY_SCHEMA_RE,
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
  isSslNegotiationFallbackEligible,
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
  parsePushWorkerProfile,
  resolveConnectionProfile,
  serializePushWorkerProfile,
  toConnectionProfile,
} from '../src/db/connection-profile';
import { defaultSpannerDatabaseId } from '../src/db/spanner-config';
import { authErrorHint, classifySpannerError, preflightSpanner } from '../src/db/spanner-preflight';
import { SpannerStore } from '../src/db/spanner-store';
import { SpannerBackendError } from '../src/errors';
import {
  DEFAULT_PG_GQL_TIMEOUT_MS,
  DEFAULT_PG_UNNEST_BYTE_BUDGET,
  PostgresGraphStore,
  asPostgresBackendError,
  chunkRowsByByteBudget,
  classifyPostgresGrpcCode,
  comparePgCCollation,
  escapePgLike,
  extractPgReferenceNameTail,
  extractPgSqlState,
  isPgUndefinedTableError,
  isTransientPgConflict,
  openPostgresGraphStore,
  resolvePgGqlTimeoutMs,
  resolvePgUnnestByteBudget,
  withPgTransientRetry,
} from '../src/backends/postgres/postgres-graph-store';
import {
  DEFAULT_PG_JOB_RETENTION_MS,
  PostgresJobLedger,
  resolvePgJobRetentionMs,
  validatePgRegistryKey,
} from '../src/backends/postgres/postgres-job-ledger';
import {
  MIN_PG_SERVER_VERSION_NUM,
  classifyPostgresPreflightError,
  postgresAuthErrorHint,
  preflightPostgres,
} from '../src/backends/postgres/postgres-preflight';
import {
  PostgresRegistryStore,
  openPostgresRegistryStore,
} from '../src/backends/postgres/postgres-registry-store';
import { POSTGRES_TYPE_CONFORMANCE_VERIFIED } from '../src/backends/postgres/type-conformance';
import { RegistryStore } from '../src/registry/registry-store';
import {
  globalConfigPath,
  readGlobalConfig,
  resolveGlobalDefault,
  writeConnectionProfile,
  writeGlobalConfig,
} from '../src/setup/global-config';

describe('pg-ident: disjoint schema & identifier quoting (REQ-SEC-01)', () => {
  it('accepts valid SpannerCG graph and registry schemas and wraps in double quotes', () => {
    expect(quotePgSchema('codegraph_registry')).toBe('"codegraph_registry"');
    expect(quotePgSchema('codegraph-registry')).toBe('"codegraph-registry"');
    expect(quotePgSchema('codegraph_registry_acme_team')).toBe('"codegraph_registry_acme_team"');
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
      `codegraph_registry_${'a'.repeat(45)}`,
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

  it('maps registryDatabase slugs into a namespace strictly disjoint from cg-* repo schemas', () => {
    expect(toPgRegistrySchema()).toBe(DEFAULT_PG_REGISTRY_SCHEMA);
    expect(toPgRegistrySchema('')).toBe(DEFAULT_PG_REGISTRY_SCHEMA);
    expect(toPgRegistrySchema('   ')).toBe(DEFAULT_PG_REGISTRY_SCHEMA);
    expect(toPgRegistrySchema(null)).toBe(DEFAULT_PG_REGISTRY_SCHEMA);
    expect(toPgRegistrySchema('codegraph-registry')).toBe('codegraph_registry');
    expect(toPgRegistrySchema('codegraph_registry')).toBe('codegraph_registry');

    // Custom registry slugs map into `codegraph_registry_<slug>` — idempotent and disjoint from `cg-*`!
    const customReg = toPgRegistrySchema('reg-payments');
    const collidingRepoGraph = defaultSpannerDatabaseId('reg/payments');
    expect(customReg).toBe('codegraph_registry_reg_payments');
    expect(collidingRepoGraph).toBe('cg-reg-payments');
    expect(customReg).not.toBe(collidingRepoGraph);
    expect(PG_REGISTRY_SCHEMA_RE.test(customReg)).toBe(true);
    expect(PG_GRAPH_SCHEMA_RE.test(customReg)).toBe(false);
    expect(PG_GRAPH_SCHEMA_RE.test(collidingRepoGraph)).toBe(true);
    expect(PG_REGISTRY_SCHEMA_RE.test(collidingRepoGraph)).toBe(false);
    expect(toPgRegistrySchema(customReg)).toBe(customReg);

    // Long custom slugs (> 44 chars) hash-clamp deterministically without collisions
    const longA = toPgRegistrySchema(`cg-it-driftreg-${'a'.repeat(40)}-1`);
    const longB = toPgRegistrySchema(`cg-it-driftreg-${'a'.repeat(40)}-2`);
    expect(longA.length).toBeLessThanOrEqual(63);
    expect(longB.length).toBeLessThanOrEqual(63);
    expect(longA).not.toBe(longB);
    expect(quotePgSchema(longA)).toBe(`"${longA}"`);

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

    const mixed = 'aé漢🚀b'.repeat(20);
    for (let maxBytes = 1; maxBytes <= 45; maxBytes++) {
      const clamped = clampIndexedString(mixed, maxBytes);
      expect(Buffer.byteLength(clamped, 'utf8')).toBeLessThanOrEqual(maxBytes);
      expect(Buffer.from(clamped, 'utf8').toString('utf8')).toBe(clamped);
      expect(clamped.includes('\uFFFD')).toBe(false);
      if (clamped.length > 0) {
        const lastCode = clamped.charCodeAt(clamped.length - 1);
        expect(lastCode < 0xd800 || lastCode > 0xdbff).toBe(true);
      }
    }
  });
});

describe('pg-ident: secret redaction, ReDoS resistance, AggregateError & fail-closed URL stripping (REQ-SEC-02)', () => {
  it('redacts passwords containing raw /, ?, #, @, :, spaces, sslpassword=, and unterminated quotes in linear time', () => {
    expect(redactPostgresUrl('')).toBe('');
    expect(redactPostgresUrl('postgresql://cg_user:s3cr3tPass@db.internal:5432/spannercg')).toBe(
      'postgresql://cg_user:***@db.internal:5432/spannercg'
    );
    // Raw unencoded `/`, `?`, `#`, `@`, and `:` inside password — including `@` BEFORE `?` or `#`!
    expect(
      redactPostgresUrl('postgresql://admin:sec/ret?frag=1#hash:p@ss@10.0.0.5:5432/cg')
    ).toBe('postgresql://admin:***@10.0.0.5:5432/cg');
    expect(redactPostgresUrl('postgres://app:P@ss?word@db/app')).toBe(
      'postgres://app:***@db/app'
    );
    expect(redactPostgresUrl('postgres://app:P@ss#2024@db/app')).toBe(
      'postgres://app:***@db/app'
    );
    // Embedded URLs containing `(`, `)`, quotes, `<`, `>`, or backticks inside passwords
    expect(
      redactPostgresUrl('failed on postgres://u:pa(ss)\'"<>`@host:5432/db during connect')
    ).toBe('failed on postgres://u:***@host:5432/db during connect');
    expect(
      redactPostgresUrl('failed on ("postgres://u:pa(ss)@host:5432/db?password=q(1)").')
    ).toBe('failed on ("postgres://u:***@host:5432/db?password=***").');
    expect(
      redactPostgresUrl('Error connecting to postgres://admin:5432/my_raw_secret@db.internal:5432/cg today')
    ).toBe('Error connecting to postgres://admin:***@db.internal:5432/cg today');
    // Standalone URL with space + `/` + `?` + `#` in password
    expect(
      redactPostgresUrl('postgresql://cg_user:my raw/pass?1#2@db.internal:5432/cg')
    ).toBe('postgresql://cg_user:***@db.internal:5432/cg');
    // Empty username with password & passwordless URL
    expect(redactPostgresUrl('postgresql://:onlypass@localhost/cg')).toBe(
      'postgresql://:***@localhost/cg'
    );
    // Percent-encoded query parameter names (`?pass%77ord=`, `?sslpass%77ord=`, `?%70%61%73%73%77%64=`, `?%70%77%64=`)
    // plus malformed percent sequences that would throw URIError on unguarded decodeURIComponent:
    expect(
      redactPostgresUrl(
        'postgresql://cg@db.internal:5432/cg?pass%77ord=enc_sec_1&sslpass%77ord=enc_sec_2&sslmode=require'
      )
    ).toBe(
      'postgresql://cg@db.internal:5432/cg?pass%77ord=***&sslpass%77ord=***&sslmode=require'
    );
    expect(
      redactPostgresUrl(
        'connect error on ("postgres://cg@db.internal:5432/cg?%70%61%73%73%77%64=enc_sec_3&%70%77%64=enc_sec_4&%E0%A4%A=keep").'
      )
    ).toBe(
      'connect error on ("postgres://cg@db.internal:5432/cg?%70%61%73%73%77%64=***&%70%77%64=***&%E0%A4%A=keep").'
    );
    expect(
      redactPostgresUrl('postgresql://cg@db.internal:5432/cg?pass%77ord=my space secret&sslmode=require')
    ).toBe('postgresql://cg@db.internal:5432/cg?pass%77ord=***&sslmode=require');
    expect(redactPostgresUrl('failed with ?pass%77ord=bare_enc_sec in query')).toBe(
      'failed with ?pass%77ord=*** in query'
    );
    // Nested-`?` URLs (`??password=`, `?a?password=`, redirect URLs, `??pass%77ord=`) & linear-time ReDoS budget:
    expect(redactPostgresUrl('postgresql://u@h/db??password=S3cr3t')).toBe(
      'postgresql://u@h/db??password=***'
    );
    expect(redactPostgresUrl('postgresql://u@h/db?a?password=S3cr3t')).toBe(
      'postgresql://u@h/db?a?password=***'
    );
    expect(redactPostgresUrl('https://h/p?redirect=https://x/y?password=S3cr3t')).toBe(
      'https://h/p?redirect=https://x/y?password=***'
    );
    expect(redactPostgresUrl('postgresql://u@h/db??pass%77ord=S3cr3t')).toBe(
      'postgresql://u@h/db??pass%77ord=***'
    );
    const t0Q = performance.now();
    const manyQuestions = '?'.repeat(200_000);
    expect(redactPostgresUrl(manyQuestions)).toBe(manyQuestions);
    expect(performance.now() - t0Q).toBeLessThan(50);

    const t0Pct = performance.now();
    const manyPctSegments = ('?' + '%77'.repeat(4)).repeat(25_000);
    expect(redactPostgresUrl(manyPctSegments)).toBe(manyPctSegments);
    expect(performance.now() - t0Pct).toBeLessThan(50);
    expect(redactPostgresUrl('postgresql://cg_user@db.internal:5432/spannercg')).toBe(
      'postgresql://cg_user@db.internal:5432/spannercg'
    );
    // Query parameters including `sslpassword`, raw `@`, and raw `#` (standalone & in prose)
    expect(
      redactPostgresUrl(
        'Failed postgresql://u:topsecret@h:5432/d?sslmode=require&password=qsecret&passwd=p2&sslpassword=keysecret'
      )
    ).toBe(
      'Failed postgresql://u:***@h:5432/d?sslmode=require&password=***&passwd=***&sslpassword=***'
    );
    expect(redactPostgresUrl('postgresql://app@db:5432/app?password=P@ssword')).toBe(
      'postgresql://app@db:5432/app?password=***'
    );
    expect(
      redactPostgresUrl('postgresql://app:u_sec@db:5432/app?sslpassword=a@b#c&sslmode=require')
    ).toBe('postgresql://app:***@db:5432/app?sslpassword=***&sslmode=require');
    expect(redactPostgresUrl('postgresql://app@db/app?password=Pass#2024')).toBe(
      'postgresql://app@db/app?password=***'
    );
    expect(
      redactPostgresUrl(
        'Connect failed for ("postgresql://app@db:5432/app?password=P@ssword") and <postgresql://app@db/app?sslpassword=a@b#c>.'
      )
    ).toBe(
      'Connect failed for ("postgresql://app@db:5432/app?password=***") and <postgresql://app@db/app?sslpassword=***>.'
    );
    expect(
      redactPostgresUrl('postgresql://a:sec1@b/c failed; fallback postgresql://u:sec2@d/e?password=Pass#2024')
    ).toBe('postgresql://a:***@b/c failed; fallback postgresql://u:***@d/e?password=***');
    expect(redactPostgresUrl('postgresql://u@h/db?password=my pass')).toBe(
      'postgresql://u@h/db?password=***'
    );
    expect(redactPostgresUrl('-postgres://u:secret@h/db')).toBe('-postgres://u:***@h/db');
    expect(redactPostgresUrl('postgresql:/user:s3cret@host/db')).toBe(
      'postgresql:/user:***@host/db'
    );
    expect(redactPostgresUrl('Connect failed for user:s3cret@host:5432/db')).toBe(
      'Connect failed for user:***@host:5432/db'
    );

    // libpq key=value including `sslpassword`
    expect(
      redactPostgresUrl(
        `DSN: host=127.0.0.1 user=cg password='my super secret' pwd="p2" passwd=p3 sslpassword='key pw' dbname=cg`
      )
    ).toBe('DSN: host=127.0.0.1 user=cg password=*** pwd=*** passwd=*** sslpassword=*** dbname=cg');

    // ReDoS linear-time resistance: 200 backslashes + unterminated single/double quote AND trailing `\` at EOF!
    const redosPayloadSingle = `host=127.0.0.1 password='${'\\'.repeat(200)}unterminated_secret_1\\`;
    const redosPayloadDouble = `host=127.0.0.1 sslpassword="${'\\'.repeat(200)}unterminated_secret_2\\`;
    const t0 = performance.now();
    const red1 = redactPostgresUrl(redosPayloadSingle);
    const red2 = redactPostgresUrl(redosPayloadDouble);
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(50);
    expect(red1).toBe('host=127.0.0.1 password=***');
    expect(red2).toBe('host=127.0.0.1 sslpassword=***');
    expect(red1).not.toContain('unterminated_secret_1');
    expect(red2).not.toContain('unterminated_secret_2');
    expect(redactPostgresUrl("host=127.0.0.1 password='trailing_backslash_secret\\")).toBe(
      'host=127.0.0.1 password=***'
    );
  });

  it('redacts AggregateError.errors (synthesizing non-empty message), cyclic causes, and deep cause chains', () => {
    // 1. Node dual-stack AggregateError with empty top-level message
    const sub1 = Object.assign(
      new Error('connect ECONNREFUSED ::1:5432 for postgresql://u:sub_pw1@[::1]:5432/cg'),
      { code: 'ECONNREFUSED' }
    );
    const sub2 = Object.assign(
      new Error('connect ECONNREFUSED 127.0.0.1:5432 for postgresql://u:sub_pw2@127.0.0.1:5432/cg'),
      { code: 'ECONNREFUSED' }
    );
    const agg = Object.assign(new AggregateError([sub1, sub2], ''), { code: 'ECONNREFUSED' });

    const safeAgg = redactPostgresError(agg) as AggregateError & { code?: string };
    expect(safeAgg).toBeInstanceOf(AggregateError);
    expect(safeAgg.code).toBe('ECONNREFUSED');
    expect(safeAgg.message.length).toBeGreaterThan(0);
    expect(safeAgg.message).toContain('ECONNREFUSED');
    expect(safeAgg.message).not.toContain('sub_pw1');
    expect(safeAgg.message).not.toContain('sub_pw2');
    expect(safeAgg.errors).toHaveLength(2);
    expect((safeAgg.errors[0] as Error).message).not.toContain('sub_pw1');
    expect((safeAgg.errors[1] as Error).message).not.toContain('sub_pw2');

    // 2. Cyclic `.cause` chain terminates cleanly without RangeError
    const cycA = new Error('errA postgresql://u:cyc_pw1@h/d') as Error & { cause?: unknown };
    const cycB = new Error('errB postgresql://u:cyc_pw2@h/d') as Error & { cause?: unknown };
    cycA.cause = cycB;
    cycB.cause = cycA;
    const safeCyc = redactPostgresError(cycA) as Error & { cause?: Error & { cause?: Error } };
    expect(safeCyc.message).toBe('errA postgresql://u:***@h/d');
    expect(safeCyc.cause?.message).toBe('errB postgresql://u:***@h/d');
    expect(safeCyc.cause?.cause?.message).toBe('[Circular error cause]');

    // 3. Deep `.cause` chain (> 8 levels) caps cleanly
    let cur: Error & { cause?: unknown } = new Error('leaf postgresql://u:leaf_pw@h/d');
    for (let i = 0; i < 12; i++) {
      const next: Error & { cause?: unknown } = new Error(`level-${i}`);
      next.cause = cur;
      cur = next;
    }
    const safeDeep = redactPostgresError(cur);
    let walk: unknown = safeDeep;
    let steps = 0;
    while (walk && typeof walk === 'object' && 'cause' in walk) {
      walk = (walk as { cause?: unknown }).cause;
      steps++;
    }
    expect(steps).toBeLessThanOrEqual(10);
    expect((walk as Error).message).toBe('[Max error cause depth exceeded]');

    // 4. Standard Postgres error metadata + non-Error inputs
    const pgErr = Object.assign(
      new Error('auth failed for postgresql://u:outer_pw@127.0.0.1:5432/db'),
      {
        code: '28P01',
        severity: 'FATAL',
        detail: 'conn postgresql://u:detail_pw@127.0.0.1:5432/db',
        hint: 'check sslpassword=hint_pw',
      }
    );
    const safePg = redactPostgresError(pgErr) as Error & { code?: string; detail?: string; hint?: string };
    expect(safePg.code).toBe('28P01');
    expect(safePg.detail).toBe('conn postgresql://u:***@127.0.0.1:5432/db');
    expect(safePg.hint).toBe('check sslpassword=***');
    expect(redactPostgresError('raw postgresql://u:str_pw@h/d').message).toBe('raw postgresql://u:***@h/d');
    expect(
      (redactPostgresError({ message: 'obj password=obj_pw', code: '08006' }) as { code?: string }).code
    ).toBe('08006');
    expect(redactPostgresError(404).message).toBe('404');
  });

  it('validates PostgreSQL URLs (redacting every error path) and fails closed in stripPostgresUrlCredentials', () => {
    expect(validatePostgresUrl('  postgresql://u:p@db.example.com:5432/cg?sslmode=require  ')).toBe(
      'postgresql://u:p@db.example.com:5432/cg?sslmode=require'
    );
    expect(validatePostgresUrl('postgres://[::1]:5432/cg')).toBe('postgres://[::1]:5432/cg');
    expect(validatePostgresUrl('postgresql:///cg?host=/var/run/postgresql')).toBe(
      'postgresql:///cg?host=/var/run/postgresql'
    );
    expect(validatePostgresUrl('postgresql://cg_user@/cg?host=/var/run/postgresql')).toBe(
      'postgresql://cg_user@/cg?host=/var/run/postgresql'
    );

    const assertRejectedWithoutSecret = (badUrl: string, secret: string, pattern: RegExp) => {
      let caught: unknown;
      expect(() => {
        try {
          validatePostgresUrl(badUrl);
        } catch (err) {
          caught = err;
          throw err;
        }
      }).toThrow(pattern);
      expect(caught).toBeInstanceOf(SpannerConfigError);
      expect((caught as Error).message).not.toContain(secret);
    };

    expect(() => validatePostgresUrl('')).toThrow(/cannot be empty/);
    assertRejectedWithoutSecret('http://u:sec_http@localhost:5432/cg', 'sec_http', /expected "postgresql:\/\/"/);
    assertRejectedWithoutSecret('postgresql:/user:s3cret@host/db', 's3cret', /expected "postgresql:\/\/"/);
    assertRejectedWithoutSecret('user:s3cret@host:5432/db', 's3cret', /expected "postgresql:\/\/"/);
    assertRejectedWithoutSecret('postgresql://u:sec_nohost@/cg', 'sec_nohost', /missing hostname/);
    assertRejectedWithoutSecret('postgresql://u:sec_port0@host:0/cg', 'sec_port0', /port must be between 1 and 65535/);
    assertRejectedWithoutSecret('postgresql://u:sec_port99@host:99999/cg', 'sec_port99', /could not parse URI/);
    assertRejectedWithoutSecret('postgresql://u:sec_ssl@host:5432/cg?sslmode=bogus', 'sec_ssl', /Unsupported sslmode/);
    assertRejectedWithoutSecret('postgresql://u:sec_ipv6@[bad-ipv6', 'sec_ipv6', /could not parse URI/);
    // Raw `/`, `?`, `#`, `@`, or space in password MUST fail closed without leaking the secret!
    assertRejectedWithoutSecret(
      'postgresql://admin:5432/pathname_smuggled_secret@db.internal:5432/cg',
      'pathname_smuggled_secret',
      /could not parse URI/
    );
    assertRejectedWithoutSecret(
      'postgresql://admin:sec?query_smuggled@db.internal:5432/cg',
      'query_smuggled',
      /could not parse URI/
    );
    assertRejectedWithoutSecret(
      'postgresql://admin:sec@at_smuggled@db.internal:5432/cg',
      'at_smuggled',
      /could not parse URI/
    );
    assertRejectedWithoutSecret(
      'postgres://app:P@ss?word@db/app',
      'ss?word',
      /unencoded "@"/
    );
    assertRejectedWithoutSecret(
      'postgres://app:P@ss#2024@db/app',
      '2024',
      /URL fragments \("#"\)/
    );
    assertRejectedWithoutSecret(
      'postgresql://app@db:5432/app?password=P@secretTail',
      'secretTail',
      /unencoded "@"/
    );
    assertRejectedWithoutSecret(
      'postgresql://app@db:5432/app?sslpassword=a@b#c',
      'b#c',
      /URL fragments \("#"\)/
    );
    assertRejectedWithoutSecret(
      'postgresql://app@db/app?password=Pass#2024',
      '2024',
      /URL fragments \("#"\)/
    );
    assertRejectedWithoutSecret(
      'postgresql://admin:space secret@db.internal:5432/cg',
      'space secret',
      /whitespace in URL/
    );
    assertRejectedWithoutSecret(
      'postgresql://u@h/db?password=my pass',
      'pass',
      /whitespace/
    );
    assertRejectedWithoutSecret(
      'postgresql://u@h/db?password=my secret_word',
      'secret_word',
      /whitespace/
    );

    // stripPostgresUrlCredentials strips userinfo + password/passwd/pwd/sslpassword and FAILS CLOSED on malformed inputs
    expect(
      stripPostgresUrlCredentials(
        'postgresql://cg_app:s3cr3t@db.internal:5432/spannercg?sslmode=verify-full&password=p2&Pwd=p3&sslpassword=kpw'
      )
    ).toBe('postgresql://cg_app@db.internal:5432/spannercg?sslmode=verify-full');
    expect(
      stripPostgresUrlCredentials('postgresql://cg_app:s3cr3t@/spannercg?host=/var/run/postgresql')
    ).toBe('postgresql://cg_app@/spannercg?host=/var/run/postgresql');

    for (const [invalid, forbiddenLeak] of [
      ['', 'secret'],
      ['http://u:secret@host/db', 'secret'],
      ['postgresql://u:secret@[bad', 'secret'],
      ['postgresql://admin:5432/smuggled_secret@db.internal:5432/cg', 'smuggled_secret'],
      ['postgres://app:P@ss_secret?word@db/app', 'ss_secret'],
      ['postgres://app:P@ss_secret#2024@db/app', '2024'],
      ['postgresql://app@db:5432/app?password=P@secretTail', 'secretTail'],
      ['postgresql://app@db:5432/app?sslpassword=a@b#c', 'b#c'],
      ['postgresql://app@db/app?password=Pass#2024', '2024'],
      ['postgresql://u@h/db?password=my pass', 'pass'],
      ['postgresql://u@h/db?password=my secret_word', 'secret_word'],
      ['postgresql:/user:s3cret@host/db', 's3cret'],
      ['user:s3cret@host:5432/db', 's3cret'],
    ] as const) {
      let stripErr: unknown;
      expect(() => {
        try {
          stripPostgresUrlCredentials(invalid);
        } catch (err) {
          stripErr = err;
          throw err;
        }
      }).toThrow(SpannerConfigError);
      expect((stripErr as Error).message).not.toContain(forbiddenLeak);
    }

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

  it('renders schema-qualified graph and registry DDL templates with COLLATE "C", left(..., 600), and bounded tsvector', () => {
    const graphStmts = renderPostgresGraphDdl('cg-acme-service');
    expect(graphStmts.length).toBeGreaterThanOrEqual(15);
    expect(graphStmts[0]).toBe('CREATE SCHEMA IF NOT EXISTS "cg-acme-service"');
    expect(graphStmts.some((s) => s.includes('"cg-acme-service".nodes'))).toBe(true);
    expect(graphStmts.some((s) => s.includes('COLLATE "C"'))).toBe(true);
    expect(graphStmts.some((s) => s.includes('left(qualified_name, 600)'))).toBe(true);
    expect(graphStmts.some((s) => s.includes('left(coalesce(docstring'))).toBe(true);
    expect(graphStmts.every((s) => !s.includes('__PG_SCHEMA__'))).toBe(true);

    const regStmts = renderPostgresRegistryDdl('codegraph-registry');
    expect(regStmts.length).toBeGreaterThanOrEqual(10);
    expect(regStmts[0]).toBe('CREATE SCHEMA IF NOT EXISTS "codegraph_registry"');
    expect(regStmts.some((s) => s.includes('"codegraph_registry".repos'))).toBe(true);
    expect(regStmts.some((s) => s.includes('COLLATE "C"'))).toBe(true);
    expect(regStmts.every((s) => !s.includes('__PG_SCHEMA__'))).toBe(true);

    expect(() => renderPostgresGraphDdl('public')).toThrow(/Invalid PostgreSQL schema identifier/);
  });
});

describe('connection-profile, global-config & zero-GCP-egress store/preflight guards (REQ-ISO-01, REQ-SEC-02, REQ-SEC-03)', () => {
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

  it('respects explicit SPANNERCG_SPANNER_BACKEND=cloud|omni over SPANNERCG_POSTGRES_URL in both connection-profile and global-config', () => {
    const pgUrl = 'postgresql://cg_app:secret@127.0.0.1:5432/spannercg';

    const cloudEnv = makeEnv({
      SPANNERCG_SPANNER_BACKEND: 'cloud',
      SPANNERCG_SPANNER_INSTANCE: 'prod-inst',
      SPANNERCG_SPANNER_PROJECT: 'prod-proj',
      SPANNERCG_POSTGRES_URL: pgUrl,
    });
    expect(resolveConnectionProfile(cloudEnv)?.profile).toEqual({
      backend: 'cloud',
      instance: 'prod-inst',
      project: 'prod-proj',
    });
    const cloudDef = resolveGlobalDefault(cloudEnv);
    expect(cloudDef.backend).toBe('cloud');
    expect(cloudDef.postgresUrl).toBeUndefined();

    // Even if SPANNERCG_POSTGRES_URL is malformed when explicit cloud/omni is selected, global-config ignores it!
    const omniEnv = makeEnv({
      SPANNERCG_SPANNER_BACKEND: 'omni',
      SPANNERCG_POSTGRES_URL: 'not-even-a-valid-url-with-secret',
    });
    expect(resolveConnectionProfile(omniEnv)?.profile.backend).toBe('omni');
    const omniDef = resolveGlobalDefault(omniEnv);
    expect(omniDef.backend).toBe('omni');
    expect(omniDef.postgresUrl).toBeUndefined();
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
      'postgresql://cg_writer:SUPER_SECRET_PW@rds.acme.internal:5432/spannercg?sslmode=require&password=QUERY_SECRET&sslpassword=SSL_KEY_PW';

    writeConnectionProfile({ backend: 'cloud', project: 'p1', instance: 'i1' }, { registryDatabase: 'reg1' }, env);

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
    expect(rawOnDisk).not.toContain('SSL_KEY_PW');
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

    writeConnectionProfile(
      { backend: 'omni', endpoint: '127.0.0.1:15000', project: 'default', instance: 'default' },
      {},
      env
    );
    expect(readGlobalConfig(env).postgresUrl).toBeUndefined();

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

  it('dispatches SpannerStore, RegistryStore, and preflightSpanner to PostgreSQL adapters without loading GCP Spanner/ADC', async () => {
    const savedAdc = process.env.GOOGLE_APPLICATION_CREDENTIALS;
    process.env.GOOGLE_APPLICATION_CREDENTIALS = '/nonexistent/spannercg-no-adc.json';
    const pgUrl = 'postgresql://cg_user@127.0.0.1:1/spannercg';
    try {
      const pgCoords = {
        backend: 'postgres' as const,
        instance: 'postgres',
        database: 'cg-acme-repo',
        postgresUrl: pgUrl,
      };
      const opened = SpannerStore.open(pgCoords);
      expect(opened).toBeInstanceOf(PostgresGraphStore);
      await opened.close();
      await expect(opened.getMetadata('schema_version')).rejects.toThrow(/is closed/);

      // Rejects non-graph schema names (e.g. registry schema or invalid identifier) at open time
      expect(() =>
        SpannerStore.open({ ...pgCoords, database: 'codegraph_registry' })
      ).toThrow(/expected "cg-<lowercase-alnum-hyphen>"/);
      expect(() =>
        openPostgresGraphStore({
          backend: 'cloud',
          instance: 'inst-1',
          database: 'cg-acme-repo',
        })
      ).toThrow(/requires backend: "postgres"/);

      const openedReg = RegistryStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: 'codegraph-registry',
        postgresUrl: pgUrl,
      });
      expect(openedReg).toBeInstanceOf(PostgresRegistryStore);
      expect((openedReg as unknown as PostgresRegistryStore).postgresJobLedger).toBeInstanceOf(
        PostgresJobLedger
      );
      await expect(
        openedReg.runTransaction(async () => 'never')
      ).rejects.toThrow(/does not execute GoogleSQL SpannerRwTransaction/);
      await openedReg.close();
      await expect(openedReg.listRepos()).rejects.toThrow(/is closed/);

      expect(() =>
        openPostgresRegistryStore({
          backend: 'cloud',
          instance: 'inst-1',
        })
      ).toThrow(/requires backend: "postgres"/);
      expect(() =>
        RegistryStore.open({
          ...pgCoords,
          database: 'public',
        })
      ).toThrow(/Invalid PostgreSQL registry schema slug/);

      // preflightSpanner honors its "Never throws — failures land in .error" contract without touching GCP!
      const preflightRes = await preflightSpanner(pgCoords);
      expect(preflightRes.ok).toBe(false);
      expect(preflightRes.checked).toBe(true);
      expect(preflightRes.error).toMatch(/Could not reach PostgreSQL/);
    } finally {
      await closePostgresPool(pgUrl);
      if (savedAdc === undefined) delete process.env.GOOGLE_APPLICATION_CREDENTIALS;
      else process.env.GOOGLE_APPLICATION_CREDENTIALS = savedAdc;
    }
  });

  it('preflightPostgres & error classifiers cover skip-env, PG < 18 version floor, schema checks, auth hints, and secret redaction', async () => {
    const pgCoords = {
      backend: 'postgres' as const,
      instance: 'postgres',
      database: 'cg-acme-repo',
      postgresUrl: 'postgresql://cg_user:top_secret_pw@127.0.0.1:5432/spannercg',
    };

    // 1. SPANNERCG_SKIP_SPANNER_PREFLIGHT=1 bypasses network checks cleanly
    const skipped = await preflightPostgres(pgCoords, {
      env: { SPANNERCG_SKIP_SPANNER_PREFLIGHT: '1' },
    });
    expect(skipped).toEqual({
      checked: false,
      ok: true,
      instanceExists: false,
      databaseExists: false,
      hasGraph: false,
    });

    // 2. Non-postgres backend config rejected cleanly without throwing
    const wrongBackend = await preflightPostgres({
      backend: 'omni',
      instance: 'default',
      database: 'cg-acme-repo',
      endpoint: '127.0.0.1:15000',
    });
    expect(wrongBackend.ok).toBe(false);
    expect(wrongBackend.error).toMatch(/requires backend="postgres"/);

    // 3. Invalid postgresUrl config rejected with redacted error
    const badUrl = await preflightPostgres({
      backend: 'postgres',
      instance: 'postgres',
      database: 'cg-acme-repo',
      postgresUrl: 'http://cg_user:leak_me@127.0.0.1:5432/db',
    });
    expect(badUrl.ok).toBe(false);
    expect(badUrl.error).toMatch(/PostgreSQL configuration error/);
    expect(badUrl.error).not.toContain('leak_me');

    // 3b. Invalid database schema identifier rejected via quotePgSchema validation (ok=false)
    for (const invalidDb of ['public', 'bad_schema', 'cg-', 'cg-DROP;TABLE']) {
      const badSchema = await preflightPostgres({
        ...pgCoords,
        database: invalidDb,
      });
      expect(badSchema.ok).toBe(false);
      expect(badSchema.error).toMatch(/PostgreSQL configuration error.*Invalid PostgreSQL schema identifier/);
    }

    // 4. Server version < 180000 rejected cleanly
    expect(MIN_PG_SERVER_VERSION_NUM).toBe(180_000);
    const oldPg = await preflightPostgres(pgCoords, {
      env: {},
      pool: {
        query: async () => ({ rows: [{ ver_num: 170004, ver_str: '17.4' }] as never }),
      },
    });
    expect(oldPg.ok).toBe(false);
    expect(oldPg.instanceExists).toBe(true);
    expect(oldPg.error).toMatch(/PostgreSQL 18 or newer is required.*17\.4/);

    // 5. Server version >= 180000 with existing schema (`to_regnamespace` + `has_schema_privilege`)
    //    + undefined project_metadata table -> hasGraph=false, ok=true
    let callIdx = 0;
    const emptySchemaRes = await preflightPostgres(pgCoords, {
      env: {},
      pool: {
        query: async () => {
          callIdx++;
          if (callIdx === 1) return { rows: [{ ver_num: 180007, ver_str: '18.7' }] as never };
          if (callIdx === 2) {
            return { rows: [{ ns: '"cg-acme-repo"', has_usage: true }] as never };
          }
          throw Object.assign(new Error('relation project_metadata does not exist'), {
            code: '42P01',
          });
        },
      },
    });
    expect(emptySchemaRes).toEqual({
      checked: true,
      ok: true,
      instanceExists: true,
      databaseExists: true,
      hasGraph: false,
    });

    // 5b. Physical schema exists (`to_regnamespace` non-null) but role lacks USAGE privilege -> ok=false, databaseExists=true
    let noUsageIdx = 0;
    const noUsageRes = await preflightPostgres(pgCoords, {
      env: {},
      pool: {
        query: async () => {
          noUsageIdx++;
          if (noUsageIdx === 1) return { rows: [{ ver_num: 180007, ver_str: '18.7' }] as never };
          return { rows: [{ ns: '"cg-acme-repo"', has_usage: false }] as never };
        },
      },
    });
    expect(noUsageRes.ok).toBe(false);
    expect(noUsageRes.databaseExists).toBe(true);
    expect(noUsageRes.error).toMatch(/Insufficient PostgreSQL privileges/);

    // 5c. Valid registry schema identifier (`codegraph-registry`) probes registry namespace cleanly
    let regCheckIdx = 0;
    const regSchemaRes = await preflightPostgres(
      { ...pgCoords, database: 'codegraph-registry' },
      {
        env: {},
        pool: {
          query: async () => {
            regCheckIdx++;
            if (regCheckIdx === 1) return { rows: [{ ver_num: 180007, ver_str: '18.7' }] as never };
            return { rows: [{ ns: 'codegraph_registry', has_usage: true }] as never };
          },
        },
      }
    );
    expect(regSchemaRes).toEqual({
      checked: true,
      ok: true,
      instanceExists: true,
      databaseExists: true,
      hasGraph: false,
    });

    // 6. Existing schema where reading project_metadata fails with 42501 permission denied -> ok=false
    let permIdx = 0;
    const permDeniedRes = await preflightPostgres(pgCoords, {
      env: {},
      pool: {
        query: async () => {
          permIdx++;
          if (permIdx === 1) return { rows: [{ ver_num: 190000, ver_str: '19.0' }] as never };
          if (permIdx === 2) {
            return { rows: [{ ns: '"cg-acme-repo"', has_usage: true }] as never };
          }
          throw Object.assign(
            new Error('permission denied for table project_metadata at postgresql://u:pw_leak@127.0.0.1:5432/db'),
            { code: '42501' }
          );
        },
      },
    });
    expect(permDeniedRes.ok).toBe(false);
    expect(permDeniedRes.error).toMatch(/Insufficient PostgreSQL privileges/);
    expect(permDeniedRes.error).not.toContain('pw_leak');

    // 7. Auth & error classification helpers (incl. 28000 `no encryption` TLS hint + server message retention)
    expect(postgresAuthErrorHint(null)).toBeNull();
    const pwErr = asPostgresBackendError(
      Object.assign(
        new Error('password authentication failed for user "cg" at postgres://cg:s3cr3t@host:5432/db'),
        { code: '28P01' }
      )
    );
    expect((pwErr as unknown as { code?: number; sqlState?: string }).code).toBe(16);
    expect((pwErr as unknown as { sqlState?: string }).sqlState).toBe('28P01');
    expect(authErrorHint(pwErr)).toMatch(/PostgreSQL authentication failed.*password authentication failed for user "cg"/);
    expect(authErrorHint(pwErr)).not.toMatch(/gcloud auth/);
    expect(authErrorHint(pwErr)).not.toContain('s3cr3t');

    const tlsRequiredErr = asPostgresBackendError(
      Object.assign(
        new Error('no pg_hba.conf entry for host "10.0.1.5", user "cg_iam", database "spannercg", no encryption (postgres://cg_iam:tok_secret@rds:5432/spannercg)'),
        { code: '28000' }
      )
    );
    const tlsHint = authErrorHint(tlsRequiredErr);
    expect(tlsHint).toMatch(/rejected unencrypted connection.*no pg_hba\.conf entry/);
    expect(tlsHint).toMatch(/sslmode=require.*sslmode=verify-full.*PGSSLROOTCERT/);
    expect(tlsHint).not.toContain('tok_secret');

    // Cloud Spanner gRPC OpenSSL errors (`SSL ... certificate required`) have zero PostgreSQL
    // evidence and MUST NOT be hijacked by `postgresAuthErrorHint`!
    const grpcSslUnavailable = Object.assign(
      new Error('14 UNAVAILABLE: SSL routines:ssl3_read_bytes:tlsv13 alert certificate required'),
      { code: 14 }
    );
    expect(postgresAuthErrorHint(grpcSslUnavailable)).toBeNull();
    expect(authErrorHint(grpcSslUnavailable)).toBeNull();

    const grpcSslUnauth = Object.assign(
      new Error('16 UNAUTHENTICATED: SSL routines:ssl3_read_bytes:tlsv13 alert certificate required'),
      { code: 16 }
    );
    expect(postgresAuthErrorHint(grpcSslUnauth)).toBeNull();
    expect(authErrorHint(grpcSslUnauth)).toMatch(/gcloud auth application-default login/);

    // Genuine PG DatabaseError fields (`severity` + `routine`) without sqlState still qualify as PG evidence
    const pgDriverAuthErr = Object.assign(
      new Error('PAM authentication failed for user "cg_iam"'),
      { severity: 'FATAL', routine: 'auth_failed' }
    );
    expect(authErrorHint(pgDriverAuthErr)).toMatch(/PostgreSQL authentication failed/);

    const cmdErr = new Error('SPANNERCG_POSTGRES_PASSWORD_CMD failed with exit code 1.');
    expect(postgresAuthErrorHint(cmdErr)).toMatch(/dynamic password command failed/);

    expect(
      classifyPostgresPreflightError(
        Object.assign(new Error('database "missing" does not exist'), { code: '3D000' }),
        pgCoords
      )
    ).toMatch(/CREATE DATABASE/);
    expect(
      classifyPostgresPreflightError(
        Object.assign(new Error('canceling statement due to statement timeout'), { code: '57014' }),
        pgCoords
      )
    ).toMatch(/timed out/);
    expect(
      classifySpannerError(
        Object.assign(new Error('unexpected failure postgres://u:sec@h:5432/d'), { code: 'XX000' }),
        pgCoords
      )
    ).toSatisfy((msg: string) => msg.includes('PostgreSQL preflight failed') && !msg.includes('sec'));

    // 8. resolvePgJobRetentionMs & validatePgRegistryKey strict non-truncating key guard
    expect(resolvePgJobRetentionMs({})).toBe(DEFAULT_PG_JOB_RETENTION_MS);
    expect(resolvePgJobRetentionMs({ SPANNERCG_PG_JOB_RETENTION_MS: '60000' })).toBe(60_000);
    expect(resolvePgJobRetentionMs({ SPANNERCG_PG_JOB_RETENTION_MS: 'bad' })).toBe(
      DEFAULT_PG_JOB_RETENTION_MS
    );
    expect(validatePgRegistryKey('src/\0clean.ts', 'file_path', 2000)).toBe('src/clean.ts');
    expect(() => validatePgRegistryKey('x'.repeat(2001), 'file_path', 2000)).toThrow(
      /exceeds 2000-byte B-tree key limit/
    );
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
    expect(scoped.getTypeParser(20, 'binary')).toBe(pgGlobalTypes.getTypeParser(20, 'binary'));
    expect(scoped.getTypeParser(25, 'text')).toBe(pgGlobalTypes.getTypeParser(25, 'text'));
    expect(pgGlobalTypes.getTypeParser(20, 'text')).toBe(globalBefore);
    expect(pgGlobalTypes.getTypeParser(20, 'text')('42')).toBe('42');
  });

  it('decomposes PostgreSQL URLs without ever passing connectionString into PoolConfig', () => {
    const caPath = path.join(tmpDir, 'rds-ca.pem');
    fs.writeFileSync(caPath, '-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n');

    const { poolConfig, tokenCache, sslNegotiation } = decomposePostgresPoolConfig(
      'postgresql://cg_user:my_pass@[::1]:5433/spannercg?sslmode=verify-full&application_name=cg_test',
      {
        sslRootCert: caPath,
        max: 12,
      }
    );

    expect('connectionString' in poolConfig).toBe(false);
    expect(tokenCache).toBeNull();
    expect(sslNegotiation).toBeNull();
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
    ).toThrow(SpannerConfigError);
    expect(resolvePostgresPoolMax(undefined, { SPANNERCG_PG_POOL_MAX: 'not-a-num' })).toBe(16);
  });

  it('enforces root CA for verify-ca and produces negotiation plans for prefer and allow', () => {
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

    // allow: starts plaintext (false), fallback to opportunistic TLS
    const allowCfg = resolvePostgresSslConfig({ sslMode: 'allow' });
    expect(allowCfg.ssl).toBe(false);
    expect(allowCfg.sslNegotiation).toEqual({
      mode: 'allow',
      fallbackSsl: { rejectUnauthorized: false },
    });

    // prefer: starts opportunistic TLS, fallback to plaintext (false)
    const preferCfg = resolvePostgresSslConfig({ sslMode: 'prefer' });
    expect(preferCfg.ssl).toEqual({ rejectUnauthorized: false });
    expect(preferCfg.sslNegotiation).toEqual({
      mode: 'prefer',
      fallbackSsl: false,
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

    // verify-ca WITHOUT CA MUST fail closed with SpannerConfigError!
    expect(() => resolvePostgresSslConfig({ sslMode: 'verify-ca' })).toThrow(SpannerConfigError);
    expect(() => resolvePostgresSslConfig({ sslMode: 'verify-ca' })).toThrow(
      /sslmode=verify-ca requires a root CA certificate/
    );

    const verifyCa = resolvePostgresSslConfig({ sslMode: 'verify-ca', sslRootCert: caPath })
      .ssl as { ca: string; rejectUnauthorized: boolean; checkServerIdentity?: () => undefined };
    expect(verifyCa.ca).toBe(caPem);
    expect(verifyCa.rejectUnauthorized).toBe(true);
    expect(verifyCa.checkServerIdentity?.()).toBeUndefined();

    expect(resolvePostgresSslConfig({ sslMode: 'verify-full', sslRootCert: caPath }).ssl).toEqual({
      ca: caPem,
      rejectUnauthorized: true,
    });

    expect(() => resolvePostgresSslConfig({ sslMode: 'invalid-mode' })).toThrow(SpannerConfigError);
    expect(() =>
      resolvePostgresSslConfig({ sslMode: 'verify-full', sslRootCert: path.join(tmpDir, 'missing.pem') })
    ).toThrow(SpannerConfigError);

    expect(
      isSslNegotiationFallbackEligible('prefer', new Error('The server does not support SSL connections'))
    ).toBe(true);
    expect(
      isSslNegotiationFallbackEligible('prefer', Object.assign(new Error('auth failed'), { code: '28P01' }))
    ).toBe(false);
    expect(
      isSslNegotiationFallbackEligible(
        'allow',
        Object.assign(
          new Error(
            'no pg_hba.conf entry for host "10.0.0.2", user "cg_app", database "spannercg", no encryption'
          ),
          { code: '28000' }
        )
      )
    ).toBe(true);
    expect(isSslNegotiationFallbackEligible('allow', new Error('connect ECONNREFUSED'))).toBe(false);
  });

  it('caches DynamicPasswordCache tokens, recovers after failure, and NEVER echoes command text or stderr on error', async () => {
    const countFile = path.join(tmpDir, 'count');
    const tokFile = path.join(tmpDir, 'token');
    fs.writeFileSync(countFile, '0');
    fs.writeFileSync(tokFile, 'rds_token_v1\n');

    const cmd = `c=$(cat "${countFile}"); echo $((c + 1)) > "${countFile}"; cat "${tokFile}"`;
    const cache = new DynamicPasswordCache(cmd, { ttlMs: 60_000, timeoutMs: 5_000 });
    expect(cache.hasCachedToken()).toBe(false);

    const [t1, t2, t3, t4] = await Promise.all([
      cache.getPassword(),
      cache.getPassword(),
      cache.getPassword(),
      cache.getPassword(),
    ]);
    expect([t1, t2, t3, t4]).toEqual(['rds_token_v1', 'rds_token_v1', 'rds_token_v1', 'rds_token_v1']);
    expect(cache.hasCachedToken()).toBe(true);
    expect(fs.readFileSync(countFile, 'utf8').trim()).toBe('1');

    expect(await cache.getPassword()).toBe('rds_token_v1');
    expect(fs.readFileSync(countFile, 'utf8').trim()).toBe('1');

    fs.writeFileSync(tokFile, 'rds_token_v2\n');
    cache.invalidate();
    expect(await cache.getPassword()).toBe('rds_token_v2');
    expect(fs.readFileSync(countFile, 'utf8').trim()).toBe('2');

    const emptyCache = new DynamicPasswordCache('printf "   \\n"', { ttlMs: 1_000 });
    await expect(emptyCache.getPassword()).rejects.toThrow(/empty stdout/);

    // Command with inline CLI flag secret + stderr secret MUST NOT leak either string on exit code failure!
    const inlineCmdSecret = 'INLINE_CMD_API_KEY_998877';
    const stderrSecret = 'STDERR_BEARER_TOKEN_112233';
    const errCache = new DynamicPasswordCache(
      ` SECRET_ARG=${inlineCmdSecret}; echo "fatal: ${stderrSecret}" >&2; exit 7 `,
      { env: { ...process.env, SPANNERCG_PG_PASSWORD_TTL_MS: '5000' } }
    );
    let cmdErr: unknown;
    await expect(
      errCache.getPassword().catch((e) => {
        cmdErr = e;
        throw e;
      })
    ).rejects.toThrow(/exit code 7/);
    expect((cmdErr as Error).message).not.toContain(inlineCmdSecret);
    expect((cmdErr as Error).message).not.toContain(stderrSecret);
    expect((cmdErr as Error).stack ?? '').not.toContain(inlineCmdSecret);
    expect((cmdErr as Error).stack ?? '').not.toContain(stderrSecret);

    // Timeout failure reports timeout without echoing command text
    const timeoutSecret = 'TIMEOUT_INLINE_SECRET_4455';
    const timeoutCache = new DynamicPasswordCache(`X=${timeoutSecret} sleep 2`, {
      timeoutMs: 120,
      ttlMs: 1_000,
    });
    let toErr: unknown;
    await expect(
      timeoutCache.getPassword().catch((e) => {
        toErr = e;
        throw e;
      })
    ).rejects.toThrow(/timed out after 120ms/);
    expect((toErr as Error).message).not.toContain(timeoutSecret);

    // Both 28P01 and 28000 (RDS IAM PAM) are recognized as auth-retryable
    expect(isInvalidPasswordError({ code: '28P01' })).toBe(true);
    expect(isInvalidPasswordError({ code: '28000' })).toBe(true);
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

    await p3.end();
    expect(getActivePostgresPoolCount()).toBe(0);

    await closePostgresPool('postgresql://u@127.0.0.1:5432/never_opened');
    await closeAllPostgresPools();
    expect(getActivePostgresPoolCount()).toBe(0);
  });

  it('instrumentPostgresPool handles prefer/allow SSL negotiation fallback, 28P01/28000 auth retry, and error redaction', async () => {
    const { EventEmitter } = await import('node:events');
    const tokFile = path.join(tmpDir, 'inst-tok');
    fs.writeFileSync(tokFile, 'tok_initial');
    const cache = new DynamicPasswordCache(`cat "${tokFile}"`, { ttlMs: 60_000 });

    const makeMockPool = (
      outcomes: Array<Error | 'ok'>,
      opts?: {
        queryError?: Error;
        sslNegotiation?: import('../src/backends/postgres/pg-pool').PgSslNegotiationPlan | null;
        initialSsl?: import('../src/backends/postgres/pg-pool').PoolConfig['ssl'];
      }
    ) => {
      let idx = 0;
      const emitter = new EventEmitter() as unknown as import('../src/backends/postgres/pg-pool').Pool & {
        options: { ssl?: unknown };
      };
      emitter.options = { ssl: opts?.initialSsl };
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
          if (opts?.queryError) cb(opts.queryError);
          else cb(null, { rows: [{ ok: 1 }] });
          return;
        }
        if (opts?.queryError) return Promise.reject(opts.queryError);
        return Promise.resolve({ rows: [{ ok: 1 }] });
      }) as typeof emitter.query;

      return instrumentPostgresPool(emitter, cache, opts?.sslNegotiation ?? null) as typeof emitter;
    };

    const mkAuthErr = (code: '28P01' | '28000', secret: string) =>
      Object.assign(new Error(`auth failed postgresql://u:${secret}@127.0.0.1:5432/db`), { code });

    // 1. Idle error event invalidates cache on 28P01 & 28000
    await cache.getPassword();
    expect(cache.hasCachedToken()).toBe(true);
    const pIdle = makeMockPool(['ok']);
    pIdle.emit('error', mkAuthErr('28000', 'idle_secret'));
    expect(cache.hasCachedToken()).toBe(false);
    pIdle.emit('error', new Error('non-auth socket reset'));

    // 2. sslmode=prefer: concurrent Promise.all connects share single-flight probe -> all 3 succeed!
    const pPrefer = makeMockPool(
      [new Error('The server does not support SSL connections'), 'ok', 'ok', 'ok'],
      {
        initialSsl: { rejectUnauthorized: false },
        sslNegotiation: { mode: 'prefer', fallbackSsl: false },
      }
    );
    const [pc1, pc2, pc3] = await Promise.all([
      pPrefer.connect(),
      pPrefer.connect(),
      pPrefer.connect(),
    ]);
    expect([pc1, pc2, pc3].every(Boolean)).toBe(true);
    expect(pPrefer.options.ssl).toBe(false);

    // 2b. sslmode=prefer locks TLS permanently on first TLS success (never downgrades on a later TLS error!)
    const pPreferLockedTls = makeMockPool(
      ['ok', new Error('There was an error establishing an SSL connection')],
      {
        initialSsl: { rejectUnauthorized: false },
        sslNegotiation: { mode: 'prefer', fallbackSsl: false },
      }
    );
    expect(await pPreferLockedTls.connect()).toBeDefined();
    expect(pPreferLockedTls.options.ssl).toEqual({ rejectUnauthorized: false });
    await expect(pPreferLockedTls.connect()).rejects.toThrow(
      /error establishing an SSL connection/
    );
    expect(pPreferLockedTls.options.ssl).toEqual({ rejectUnauthorized: false });

    // 3. sslmode=allow + PG18/RDS force_ssl (`28000 ... no encryption`) + stale IAM token (`28000` PAM) -> upgrades to TLS THEN refreshes token & succeeds!
    await cache.getPassword();
    const pAllow = makeMockPool(
      [
        Object.assign(
          new Error(
            'FATAL: no pg_hba.conf entry for host "10.0.0.5", user "cg_app", database "spannercg", no encryption'
          ),
          { code: '28000' }
        ),
        mkAuthErr('28000', 'stale_iam_tok'),
        'ok',
      ],
      {
        initialSsl: false,
        sslNegotiation: { mode: 'allow', fallbackSsl: { rejectUnauthorized: false } },
      }
    );
    expect(await pAllow.connect()).toBeDefined();
    expect(pAllow.options.ssl).toEqual({ rejectUnauthorized: false });
    expect(cache.hasCachedToken()).toBe(false);

    // 4. Promise connect: 28P01 on both attempts -> throws redacted 28P01
    await cache.getPassword();
    const pPromFail = makeMockPool([mkAuthErr('28P01', 's1'), mkAuthErr('28P01', 's2')]);
    await expect(pPromFail.connect()).rejects.toSatisfy(
      (e: Error & { code?: string }) => e.code === '28P01' && !e.message.includes('s2')
    );

    // 5. Callback connect: ok, 28000->ok, and error redaction
    const cbCall = (p: ReturnType<typeof makeMockPool>) =>
      new Promise<unknown>((resolve, reject) => {
        p.connect((err, client) => (err ? reject(err) : resolve(client)));
      });
    expect(await cbCall(makeMockPool(['ok']))).toBeDefined();
    await cache.getPassword();
    expect(await cbCall(makeMockPool([mkAuthErr('28000', 'cb1'), 'ok']))).toBeDefined();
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

    const pQueryErr = makeMockPool(['ok'], {
      queryError: new Error('query failed postgresql://u:q_secret@127.0.0.1:5432/db'),
    });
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

  it('executes withPgTransaction commit, silent COMMIT->ROLLBACK detection, rollback, dead-socket eviction, and guaranteed client.release()', async () => {
    const makeFakePool = (opts?: {
      failBegin?: boolean;
      failRollback?: boolean;
      commitReturnsRollbackTag?: boolean;
    }) => {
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
          const cmdTag =
            text === 'COMMIT' && opts?.commitReturnsRollbackTag ? 'ROLLBACK' : text.split(' ')[0]!;
          return { rows: [], rowCount: 0, command: cmdTag, oid: 0, fields: [] };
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

      return {
        pool,
        executed,
        getReleasedCount: () => releasedCount,
        getReleasedErr: () => releasedWithErr,
      };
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

    const rc = makeFakePool();
    await withPgTransaction(rc.pool, async () => 'ok', { isolationLevel: 'READ COMMITTED' });
    expect(rc.executed[0]).toBe('BEGIN ISOLATION LEVEL READ COMMITTED');
    const rr = makeFakePool();
    await withPgTransaction(rr.pool, async () => 'ok', { isolationLevel: 'REPEATABLE READ' });
    expect(rr.executed[0]).toBe('BEGIN ISOLATION LEVEL REPEATABLE READ');

    // 2. Aborted transaction where PostgreSQL returns command='ROLLBACK' on COMMIT MUST throw and release cleanly!
    const silentAbort = makeFakePool({ commitReturnsRollbackTag: true });
    await expect(
      withPgTransaction(silentAbort.pool, async () => 'should-not-succeed')
    ).rejects.toThrow(/transaction aborted and rolled back on COMMIT/);
    expect(silentAbort.executed).toEqual(['BEGIN', 'COMMIT']);
    expect(silentAbort.getReleasedCount()).toBe(1);
    expect(silentAbort.getReleasedErr()).toBeUndefined();

    // 3. Callback error triggers ROLLBACK, redacts error, and releases healthy socket without eviction error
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

    // 4. Broken socket where ROLLBACK also throws evicts dead client via client.release(releaseErr)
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

    // 5. Failure on BEGIN itself still releases client once with redacted error
    const beginFail = makeFakePool({ failBegin: true });
    await expect(withPgTransaction(beginFail.pool, async () => 'never')).rejects.toSatisfy(
      (err: Error) => !err.message.includes('begin_pw')
    );
    expect(beginFail.executed).toEqual(['BEGIN']);
    expect(beginFail.getReleasedCount()).toBe(1);
    expect(beginFail.getReleasedErr()).toBeInstanceOf(Error);
  });

  it('PostgresGraphStore pure helpers: type conformance, C collation, byte-budget chunking, transient retry, LIKE escaping, reference tail, and SQLSTATE -> gRPC error mapping + redaction', async () => {
    expect(POSTGRES_TYPE_CONFORMANCE_VERIFIED).toBe(true);

    // comparePgCCollation matches exact UTF-8 byte order (including surrogate vs high-BMP >= 0xD800!)
    expect(comparePgCCollation('same', 'same')).toBe(0);
    expect(comparePgCCollation('abc', 'abcd')).toBe(-1);
    expect(comparePgCCollation('abcd', 'abc')).toBe(1);
    expect(comparePgCCollation('type:Alpha', 'type_alias:Beta')).toBe(-1);
    // U+E000 (3-byte UTF-8: EE 80 80, UTF-16: 0xE000) vs U+1F600 (4-byte UTF-8: F0 9F 98 80, UTF-16: 0xD83D 0xDE00):
    // UTF-16 `<` puts 0xD83D < 0xE000, whereas UTF-8 `COLLATE "C"` puts EE < F0!
    expect(comparePgCCollation('\uE000', '😀')).toBeLessThan(0);
    expect(comparePgCCollation('😀', '\uE000')).toBeGreaterThan(0);

    // chunkRowsByByteBudget enforces both maxRows and maxBytes while allowing oversized 1-row chunks
    expect(chunkRowsByByteBudget([], 10, 100, () => 10)).toEqual([]);
    expect(chunkRowsByByteBudget(['a', 'bb', 'ccc', 'dddd'], 2, 100, (s) => s.length)).toEqual([
      ['a', 'bb'],
      ['ccc', 'dddd'],
    ]);
    expect(chunkRowsByByteBudget([10, 20, 90, 15, 15], 10, 35, (n) => n)).toEqual([
      [10, 20],
      [90],
      [15, 15],
    ]);

    expect(resolvePgUnnestByteBudget({})).toBe(DEFAULT_PG_UNNEST_BYTE_BUDGET);
    expect(resolvePgUnnestByteBudget({ SPANNERCG_PG_UNNEST_MAX_BYTES: '8192' })).toBe(8192);
    expect(resolvePgUnnestByteBudget({ SPANNERCG_PG_UNNEST_MAX_BYTES: 'invalid' })).toBe(
      DEFAULT_PG_UNNEST_BYTE_BUDGET
    );

    expect(resolvePgGqlTimeoutMs({})).toBe(DEFAULT_PG_GQL_TIMEOUT_MS);
    expect(resolvePgGqlTimeoutMs({ SPANNERCG_PG_GQL_TIMEOUT_MS: '5000' })).toBe(5000);
    expect(resolvePgGqlTimeoutMs({ SPANNERCG_PG_GQL_TIMEOUT_MS: 'bad' })).toBe(
      DEFAULT_PG_GQL_TIMEOUT_MS
    );

    // isTransientPgConflict, isPgUndefinedTableError, and withPgTransientRetry
    expect(isTransientPgConflict(null)).toBe(false);
    expect(isTransientPgConflict({ code: '40P01' })).toBe(true);
    expect(isTransientPgConflict({ code: '40001' })).toBe(true);
    expect(isTransientPgConflict({ code: '23505' })).toBe(false);

    expect(isPgUndefinedTableError(null)).toBe(false);
    expect(isPgUndefinedTableError({ code: '42P01' })).toBe(true);
    expect(isPgUndefinedTableError({ code: '42501' })).toBe(false);
    expect(isPgUndefinedTableError({ code: '23503' })).toBe(false);

    let retryCount = 0;
    const recovered = await withPgTransientRetry(
      async () => {
        retryCount++;
        if (retryCount === 1) throw Object.assign(new Error('deadlock'), { code: '40P01' });
        if (retryCount === 2) throw Object.assign(new Error('serialization'), { code: '40001' });
        return 'converged';
      },
      { maxAttempts: 4, baseDelayMs: 1 }
    );
    expect(recovered).toBe('converged');
    expect(retryCount).toBe(3);

    await expect(
      withPgTransientRetry(
        async () => {
          throw Object.assign(new Error('fk violation'), { code: '23503' });
        },
        { maxAttempts: 3, baseDelayMs: 1 }
      )
    ).rejects.toThrow('fk violation');

    await expect(
      withPgTransientRetry(
        async () => {
          throw Object.assign(new Error('persistent deadlock'), { code: '40P01' });
        },
        { maxAttempts: 2, baseDelayMs: 1 }
      )
    ).rejects.toThrow('persistent deadlock');

    // escapePgLike escapes \, %, and _ while stripping NUL bytes
    expect(escapePgLike('plainName')).toBe('plainName');
    expect(escapePgLike('100%_done\\')).toBe('100\\%\\_done\\\\');
    expect(escapePgLike('a\u0000b%c_d\\')).toBe('ab\\%c\\_d\\\\');

    // extractPgReferenceNameTail matches SpannerStore.markRefsFailedByIds (`.` split)
    expect(extractPgReferenceNameTail('util.doThing')).toBe('doThing');
    expect(extractPgReferenceNameTail('crate::mod::run_task')).toBe('crate::mod::run_task');
    expect(extractPgReferenceNameTail('bareFn')).toBe('bareFn');

    // classifyPostgresGrpcCode covers every SQLSTATE & network code class
    expect(classifyPostgresGrpcCode(5)).toBe(5);
    expect(classifyPostgresGrpcCode(undefined)).toBeUndefined();
    expect(classifyPostgresGrpcCode('')).toBeUndefined();
    expect(classifyPostgresGrpcCode('42P01')).toBe(5);
    expect(classifyPostgresGrpcCode('3F000')).toBe(5);
    expect(classifyPostgresGrpcCode('23505')).toBe(6);
    expect(classifyPostgresGrpcCode('42P06')).toBe(6);
    expect(classifyPostgresGrpcCode('42P07')).toBe(6);
    expect(classifyPostgresGrpcCode('42501')).toBe(7);
    expect(classifyPostgresGrpcCode('28P01')).toBe(16);
    expect(classifyPostgresGrpcCode('28000')).toBe(16);
    expect(classifyPostgresGrpcCode('57014')).toBe(4);
    expect(classifyPostgresGrpcCode('ETIMEDOUT')).toBe(4);
    expect(classifyPostgresGrpcCode('40001')).toBe(10);
    expect(classifyPostgresGrpcCode('40P01')).toBe(10);
    expect(classifyPostgresGrpcCode('53300')).toBe(14);
    expect(classifyPostgresGrpcCode('57P01')).toBe(14);
    expect(classifyPostgresGrpcCode('08006')).toBe(14);
    expect(classifyPostgresGrpcCode('ECONNREFUSED')).toBe(14);
    expect(classifyPostgresGrpcCode('XX000')).toBeUndefined();

    // asPostgresBackendError redacts credentials, puts numeric gRPC status on BOTH `.grpcCode`
    // and `.code` (for upstream callers like `probeRegistry()`), and preserves SQLSTATE on `.sqlState`!
    const expectedGrpcMap: Array<[string, number]> = [
      ['42P01', 5],
      ['23505', 6],
      ['42501', 7],
      ['28P01', 16],
      ['28000', 16],
      ['57014', 4],
      ['40001', 10],
      ['ECONNREFUSED', 14],
    ];
    for (const [sqlState, expectedGrpc] of expectedGrpcMap) {
      const mapped = asPostgresBackendError(
        Object.assign(
          new Error('connect failed for postgresql://cg_user:top_secret_pw@db.example.com:5432/cg'),
          { code: sqlState }
        )
      );
      expect(mapped).toBeInstanceOf(SpannerBackendError);
      expect(mapped.grpcCode).toBe(expectedGrpc);
      expect((mapped as unknown as { code?: number }).code).toBe(expectedGrpc);
      expect((mapped as unknown as { sqlState?: string }).sqlState).toBe(sqlState);
      expect(extractPgSqlState(mapped)).toBe(sqlState);
      expect(mapped.message).not.toContain('top_secret_pw');
      expect(mapped.message).toContain('postgresql://cg_user:***@db.example.com:5432/cg');
    }

    expect(isTransientPgConflict(asPostgresBackendError(Object.assign(new Error('dl'), { code: '40P01' })))).toBe(true);
    expect(isPgUndefinedTableError(asPostgresBackendError(Object.assign(new Error('missing'), { code: '42P01' })))).toBe(true);

    // Already-wrapped SpannerBackendError passes through (or backfills numeric `.code` / scrubs secret)
    const cleanBackendErr = asPostgresBackendError(new SpannerBackendError('already clean', 14));
    expect((cleanBackendErr as unknown as { code?: number }).code).toBe(14);
    expect(asPostgresBackendError(cleanBackendErr)).toBe(cleanBackendErr);

    const dirtyBackendErr = new SpannerBackendError(
      'failed at postgres://admin:leak_me@127.0.0.1:5432/db',
      14
    );
    const scrubbedBackendErr = asPostgresBackendError(dirtyBackendErr);
    expect(scrubbedBackendErr.grpcCode).toBe(14);
    expect((scrubbedBackendErr as unknown as { code?: number }).code).toBe(14);
    expect(scrubbedBackendErr.message).not.toContain('leak_me');

    // Deterministic UUIDv8 ref IDs and vocab rows
    const refA = {
      fromNodeId: 'fn:1',
      referenceName: 'helper',
      referenceKind: 'calls' as const,
      line: 12,
      column: 4,
      filePath: 'src/a.ts',
      language: 'typescript' as const,
    };
    const id0 = PostgresGraphStore.deterministicRefId(refA, 0);
    const id1 = PostgresGraphStore.deterministicRefId(refA, 1);
    expect(id0).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(id1).not.toBe(id0);
    expect(PostgresGraphStore.deterministicRefId(refA, 0)).toBe(id0);

    expect(PostgresGraphStore.vocabRowsForNode({ name: 'file.ts', kind: 'file' })).toEqual([]);
    expect(PostgresGraphStore.vocabRowsForNode({ name: 'WorkerService', kind: 'class' })).toEqual([
      { segment: 'worker', name: 'WorkerService' },
      { segment: 'service', name: 'WorkerService' },
    ]);
  });
});

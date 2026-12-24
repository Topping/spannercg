/**
 * Pure Offline Unit Coverage Suite for PostgreSQL Setup, Connect & Preflight
 * (`__tests__/postgres-setup-unit.test.ts`).
 *
 * Exercises 100% of flag validation, discrete URL construction, interactive
 * prompt scripting, backend switching, error classification, secret stripping,
 * and catalog preflight branches without requiring a live `pg_ctl` daemon so
 * `vitest --coverage` passes in offline unit-only CI jobs (`REQ-SEC-02`, `REQ-SEC-03`).
 */

import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  DEFAULT_POSTGRES_PLACEHOLDER_URL,
  POSTGRES_CANCEL,
  buildPostgresUrlFromDiscrete,
  postgresProbeRemedy,
  probePostgresRegistry,
  resolvePostgresConnectNonInteractive,
  resolvePostgresSetupNonInteractive,
  runPostgresConnect,
  runPostgresSetup,
  tryHandlePostgresConnectCli,
  tryHandlePostgresSetupCli,
  validatePostgresConnectFlags,
  validatePostgresSetupFlags,
  type ClackImporter,
  type PostgresConnectDeps,
  type PostgresPrompter,
  type PostgresSetupDeps,
} from '../src/setup/postgres';
import {
  checkPostgresSetupPreflight,
  postgresAuthErrorHint,
  type PgPreflightQueryClient,
} from '../src/backends/postgres/postgres-preflight';
import { asPostgresBackendError } from '../src/backends/postgres/postgres-graph-store';
import { decomposePostgresPoolConfig } from '../src/backends/postgres/pg-pool';
import {
  globalConfigPath,
  readGlobalConfig,
  writeConnectionProfile,
  writeGlobalConfig,
  type GlobalSpannerConfig,
} from '../src/setup/global-config';
import { resolveConnectionProfile } from '../src/db/connection-profile';
import { runEngineerSetup } from '../src/setup/engineer';
import { authErrorHint } from '../src/db/spanner-preflight';
import type { RegistryConfig } from '../src/registry/registry-store';

function makePrompter(
  script: Array<string | boolean | typeof POSTGRES_CANCEL>,
  opts?: { omitNote?: boolean; withPassword?: boolean }
) {
  const log: string[] = [];
  const notes: Array<{ body: string; title?: string }> = [];
  const errors: string[] = [];
  const initialValues: Array<string | undefined> = [];
  const answers = [...script];
  const next = () => {
    if (answers.length === 0) {
      throw new Error(`prompter script exhausted (log: ${log.join(' | ')})`);
    }
    return answers.shift()!;
  };
  const prompt: PostgresPrompter = {
    intro: (m) => log.push(`intro:${m}`),
    outro: (m) => log.push(`outro:${m}`),
    info: (m) => log.push(`info:${m}`),
    error: (m) => {
      log.push(`error:${m}`);
      errors.push(m);
    },
    ...(opts?.omitNote
      ? {}
      : {
          note: (body: string, title?: string) => {
            log.push(`note:${title ?? ''}:${body}`);
            notes.push({ body, title });
          },
        }),
    ...(opts?.withPassword
      ? {
          password: async (o) => {
            log.push(`password:${o.message}`);
            return next() as string | symbol;
          },
        }
      : {}),
    text: async (o) => {
      log.push(`text:${o.message}`);
      initialValues.push(o.initialValue);
      return next() as string | symbol;
    },
    confirm: async (o) => {
      log.push(`confirm:${o.message}`);
      return next() as boolean | symbol;
    },
    task: async (_s, work) => work(),
  };
  return { prompt, log, notes, errors, initialValues };
}

describe('buildPostgresUrlFromDiscrete', () => {
  it('returns null when neither explicit host nor PGHOST is present, and never embeds PGPASSWORD', () => {
    expect(buildPostgresUrlFromDiscrete(undefined, {})).toBeNull();
    expect(buildPostgresUrlFromDiscrete({}, { PGPASSWORD: 'do_not_embed_secret' })).toBeNull();

    const fromEnv = buildPostgresUrlFromDiscrete(undefined, {
      PGHOST: 'rds.acme.internal',
      PGPORT: '5433',
      PGDATABASE: 'cg_prod',
      PGUSER: 'cg_writer',
      PGPASSWORD: 'super_secret_env_password',
      PGSSLMODE: 'verify-full',
    });
    expect(fromEnv).toBe(
      'postgresql://cg_writer@rds.acme.internal:5433/cg_prod?sslmode=verify-full'
    );
    expect(fromEnv).not.toContain('super_secret_env_password');
  });

  it('formats IPv6 and Unix socket hosts and rejects invalid ports or sslmode', () => {
    expect(
      buildPostgresUrlFromDiscrete(
        { host: '::1', port: 5432, database: 'spannercg', user: 'u' },
        {}
      )
    ).toBe('postgresql://u@[::1]:5432/spannercg');

    expect(
      buildPostgresUrlFromDiscrete(
        { host: '/var/run/postgresql', port: 5434, database: 'spannercg', user: 'u', sslMode: 'disable' },
        {}
      )
    ).toBe('postgresql://u@/spannercg?host=%2Fvar%2Frun%2Fpostgresql&port=5434&sslmode=disable');

    expect(() => buildPostgresUrlFromDiscrete({ host: 'localhost', port: '99999' }, {})).toThrow(
      /port must be between 1 and 65535/
    );
    expect(() =>
      buildPostgresUrlFromDiscrete({ host: 'localhost', sslMode: 'bogus-tls' }, {})
    ).toThrow(/Unsupported PostgreSQL sslmode/);
  });
});

describe('validatePostgresSetupFlags & validatePostgresConnectFlags', () => {
  it('delegates Cloud and Omni setup invocations ({ handled: false }) and claims explicit/implicit Postgres invocations', () => {
    expect(validatePostgresSetupFlags({}, {})).toEqual({ handled: false });
    expect(validatePostgresSetupFlags({ backend: 'cloud', project: 'p', instance: 'i' }, {})).toEqual({
      handled: false,
    });
    expect(validatePostgresSetupFlags({ backend: 'omni', hasOmniTarget: true }, {})).toEqual({
      handled: false,
    });

    expect(validatePostgresSetupFlags({ backend: 'postgres' }, {})).toEqual({
      handled: true,
      ok: true,
    });
    expect(
      validatePostgresSetupFlags(
        { postgresUrl: 'postgresql://u:pw@db.internal:5432/spannercg', registryDb: 'reg-team' },
        {}
      )
    ).toEqual({ handled: true, ok: true });
    expect(
      validatePostgresSetupFlags({}, { SPANNERCG_POSTGRES_URL: 'postgresql://localhost/cg' })
    ).toEqual({ handled: true, ok: true });
    expect(
      validatePostgresSetupFlags(
        {},
        {},
        { backend: 'postgres', postgresUrl: 'postgresql://localhost:5432/cg' }
      )
    ).toEqual({ handled: true, ok: true });
    // With --reconfigure and no flags/env, yields to the interactive backend picker:
    expect(
      validatePostgresSetupFlags(
        { reconfigure: true },
        {},
        { backend: 'postgres', postgresUrl: 'postgresql://localhost:5432/cg' }
      )
    ).toEqual({ handled: false });
  });

  it('rejects conflicting setup flags and scrubs credentials from invalid --postgres-url errors', () => {
    const badBackend = validatePostgresSetupFlags({ backend: 'mysql' }, {});
    expect(badBackend).toMatchObject({ handled: true, ok: false });
    if (badBackend.handled && !badBackend.ok) {
      expect(badBackend.error).toContain('Expected "cloud", "omni", or "postgres"');
    }

    const mixBackend = validatePostgresSetupFlags(
      { backend: 'cloud', postgresUrl: 'postgresql://localhost:5432/cg' },
      {}
    );
    expect(mixBackend).toMatchObject({ handled: true, ok: false });

    const mixCloud = validatePostgresSetupFlags(
      { backend: 'postgres', project: 'gcp-proj' },
      {}
    );
    expect(mixCloud).toMatchObject({ handled: true, ok: false });

    const mixOmni = validatePostgresSetupFlags(
      { backend: 'postgres', hasOmniTarget: true },
      {}
    );
    expect(mixOmni).toMatchObject({ handled: true, ok: false });

    const badUrl = validatePostgresSetupFlags(
      { backend: 'postgres', postgresUrl: 'mysql://admin:ultra_secret_pw@db:3306/cg' },
      {}
    );
    expect(badUrl).toMatchObject({ handled: true, ok: false });
    if (badUrl.handled && !badUrl.ok) {
      expect(badUrl.error).not.toContain('ultra_secret_pw');
    }

    const badReg = validatePostgresSetupFlags(
      { backend: 'postgres', registryDb: 'public' },
      {}
    );
    expect(badReg).toMatchObject({ handled: true, ok: false });
  });

  it('validates connect flags cleanly across Cloud passthrough, Postgres routing, and conflicts', () => {
    expect(validatePostgresConnectFlags({}, {})).toEqual({ handled: false });
    expect(
      validatePostgresConnectFlags({ project: 'acme', instance: 'cg-inst' }, {})
    ).toEqual({ handled: false });

    expect(
      validatePostgresConnectFlags(
        { backend: 'postgres', postgresUrl: 'postgresql://ro@db:5432/cg', registryDatabase: 'codegraph-registry' },
        {}
      )
    ).toEqual({ handled: true, ok: true });
    expect(
      validatePostgresConnectFlags({}, { SPANNERCG_SPANNER_BACKEND: 'postgres' })
    ).toEqual({ handled: true, ok: true });
    expect(
      validatePostgresConnectFlags(
        {},
        {},
        { backend: 'postgres', postgresUrl: 'postgresql://ro@db:5432/cg' }
      )
    ).toEqual({ handled: true, ok: true });

    expect(validatePostgresConnectFlags({ backend: 'omni' }, {})).toMatchObject({
      handled: true,
      ok: false,
    });
    expect(validatePostgresConnectFlags({ backend: 'sqlite' }, {})).toMatchObject({
      handled: true,
      ok: false,
    });
    expect(
      validatePostgresConnectFlags(
        { backend: 'cloud', postgresUrl: 'postgresql://ro@db:5432/cg' },
        {}
      )
    ).toMatchObject({ handled: true, ok: false });
    expect(
      validatePostgresConnectFlags({ backend: 'postgres', instance: 'sp-inst' }, {})
    ).toMatchObject({ handled: true, ok: false });
    const badConnectUrl = validatePostgresConnectFlags(
      { postgresUrl: 'http://ro:leak_connect_pw@db:5432/cg' },
      {}
    );
    expect(badConnectUrl).toMatchObject({ handled: true, ok: false });
    if (badConnectUrl.handled && !badConnectUrl.ok) {
      expect(badConnectUrl.error).not.toContain('leak_connect_pw');
    }
    expect(
      validatePostgresConnectFlags({ backend: 'postgres', registryDatabase: 'pg_catalog' }, {})
    ).toMatchObject({ handled: true, ok: false });
  });
});

describe('checkPostgresSetupPreflight & postgresAuthErrorHint (mocked catalog queries)', () => {
  it('validates PG 18+ floor, writer vs reader privileges, and redacts credentials on every failure', async () => {
    const badCfg = await checkPostgresSetupPreflight({
      postgresUrl: 'not-a-url://user:secret_cfg_pw@host/db',
    });
    expect(badCfg.ok).toBe(false);
    expect(badCfg.failureKind).toBe('invalid-config');
    expect(badCfg.error).not.toContain('secret_cfg_pw');

    const pg17Pool: PgPreflightQueryClient = {
      query: async () => ({
        rows: [
          {
            db_name: 'spannercg',
            role_name: 'cg_writer',
            ver_num: 170004,
            ver_str: '17.4',
            can_create_schema: true,
            reg_ns: null,
            reg_has_usage: null,
            reg_has_create: null,
          } as never,
        ],
      }),
    };
    const oldVer = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg_writer:pw17@db.internal:5432/spannercg',
      pool: pg17Pool,
    });
    expect(oldVer.ok).toBe(false);
    expect(oldVer.failureKind).toBe('unsupported-version');
    expect(oldVer.error).toContain('PostgreSQL 18 or newer is required');
    expect(oldVer.error).not.toContain('pw17');

    // Writer lacking CREATE ON DATABASE:
    const noCreateDbPool: PgPreflightQueryClient = {
      query: async () => ({
        rows: [
          {
            db_name: 'spannercg',
            role_name: 'cg_readonly',
            ver_num: 180007,
            ver_str: '18.7',
            can_create_schema: false,
            reg_ns: '"codegraph_registry"',
            reg_has_usage: true,
            reg_has_create: false,
          } as never,
        ],
      }),
    };
    const writerDenied = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg_readonly:ro_pw@db.internal:5432/spannercg',
      requireWritePrivilege: true,
      pool: noCreateDbPool,
    });
    expect(writerDenied.ok).toBe(false);
    expect(writerDenied.failureKind).toBe('insufficient-privilege');
    expect(writerDenied.error).toContain('GRANT CONNECT, CREATE, TEMPORARY ON DATABASE "spannercg" TO "cg_readonly"');
    expect(writerDenied.error).toContain('spannercg connect --backend postgres');
    expect(writerDenied.error).not.toContain('ro_pw');

    // Reader (`requireWritePrivilege: false`) against the EXACT same role succeeds!
    const readerAllowed = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg_readonly:ro_pw@db.internal:5432/spannercg',
      requireWritePrivilege: false,
      pool: noCreateDbPool,
    });
    expect(readerAllowed.ok).toBe(true);
    expect(readerAllowed.serverVersion).toBe('18.7');

    // Writer with CREATE ON DATABASE but lacking CREATE on existing foreign-owned catalog schema:
    const noRegCreatePool: PgPreflightQueryClient = {
      query: async () => ({
        rows: [
          {
            db_name: 'spannercg',
            role_name: 'cg_writer2',
            ver_num: 190000,
            ver_str: '19.0',
            can_create_schema: true,
            reg_ns: '"codegraph_registry"',
            reg_has_usage: true,
            reg_has_create: false,
          } as never,
        ],
      }),
    };
    const regWriteDenied = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg_writer2@db.internal:5432/spannercg',
      requireWritePrivilege: true,
      pool: noRegCreatePool,
    });
    expect(regWriteDenied.ok).toBe(false);
    expect(regWriteDenied.failureKind).toBe('insufficient-privilege');
    expect(regWriteDenied.error).toContain('GRANT USAGE, CREATE ON SCHEMA "codegraph_registry"');

    // Reader against missing catalog schema -> registry-not-found:
    const missingRegPool: PgPreflightQueryClient = {
      query: async () => ({
        rows: [
          {
            db_name: 'spannercg',
            role_name: 'cg_ro',
            ver_num: 180007,
            ver_str: '18.7',
            can_create_schema: false,
            reg_ns: null,
            reg_has_usage: null,
            reg_has_create: null,
          } as never,
        ],
      }),
    };
    const regMissing = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg_ro@db.internal:5432/spannercg',
      requireWritePrivilege: false,
      pool: missingRegPool,
    });
    expect(regMissing.ok).toBe(false);
    expect(regMissing.failureKind).toBe('registry-not-found');

    // Reader lacking USAGE on existing catalog schema -> insufficient-privilege:
    const noUsagePool: PgPreflightQueryClient = {
      query: async () => ({
        rows: [
          {
            db_name: 'spannercg',
            role_name: 'cg_ro',
            ver_num: 180007,
            ver_str: '18.7',
            can_create_schema: false,
            reg_ns: '"codegraph_registry"',
            reg_has_usage: false,
            reg_has_create: false,
          } as never,
        ],
      }),
    };
    const noUsage = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg_ro@db.internal:5432/spannercg',
      requireWritePrivilege: false,
      pool: noUsagePool,
    });
    expect(noUsage.ok).toBe(false);
    expect(noUsage.failureKind).toBe('insufficient-privilege');
    expect(noUsage.error).toContain('GRANT USAGE ON SCHEMA "codegraph_registry"');

    // Query failures: 28P01 auth-failed, 42501 insufficient-privilege, ECONNREFUSED unreachable:
    const authFailRes = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg:bad_pw@db.internal:5432/spannercg',
      pool: {
        query: async () => {
          throw Object.assign(
            new Error('password authentication failed for user "cg" (postgresql://cg:bad_pw@db.internal:5432/spannercg)'),
            { code: '28P01' }
          );
        },
      },
    });
    expect(authFailRes.failureKind).toBe('auth-failed');
    expect(authFailRes.error).not.toContain('bad_pw');

    const permFailRes = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg:perm_pw@db.internal:5432/spannercg',
      pool: {
        query: async () => {
          throw Object.assign(new Error('permission denied for database spannercg'), {
            code: '42501',
          });
        },
      },
    });
    expect(permFailRes.failureKind).toBe('insufficient-privilege');
    expect(permFailRes.error).not.toContain('perm_pw');

    const unreachRes = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg:net_pw@db.internal:5432/spannercg',
      pool: {
        query: async () => {
          throw Object.assign(new Error('connect ECONNREFUSED 10.0.0.12:5432'), {
            code: 'ECONNREFUSED',
          });
        },
      },
    });
    expect(unreachRes.failureKind).toBe('unreachable');
    expect(unreachRes.error).not.toContain('net_pw');

    // Pool creation failure (e.g. missing PGSSLROOTCERT file) & empty catalog rows:
    const badCertRes = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg:cert_pw@db.internal:5432/spannercg?sslmode=verify-full',
      env: { PGSSLROOTCERT: '/nonexistent/spannercg-missing-ca.pem' },
    });
    expect(badCertRes.ok).toBe(false);
    expect(badCertRes.failureKind).toBe('invalid-config');
    expect(badCertRes.error).not.toContain('cert_pw');

    const emptyRowRes = await checkPostgresSetupPreflight({
      postgresUrl: 'postgresql://cg@db.internal:5432/spannercg',
      pool: { query: async () => ({ rows: [] }) },
    });
    expect(emptyRowRes.ok).toBe(false);
    expect(emptyRowRes.failureKind).toBe('unreachable');

    // 42501 postgresAuthErrorHint works on both raw and asPostgresBackendError-wrapped PG SQLSTATE without hijacking Cloud Spanner numeric code 7:
    expect(
      postgresAuthErrorHint(Object.assign(new Error('permission denied for table repos'), { code: '42501' }))
    ).toContain('Insufficient PostgreSQL privileges');
    const wrapped42501 = asPostgresBackendError(
      Object.assign(new Error('permission denied for table repos'), { code: '42501' })
    );
    expect(postgresAuthErrorHint(wrapped42501)).toContain('insufficient PostgreSQL privileges');
    expect(authErrorHint({ code: 7, message: 'permission denied' })).toBeNull();
  });
});

describe('runPostgresSetup', () => {
  it('fresh interactive setup: strips credentials from prompt & disk, bootstraps catalog, emits credential note, and installs agents', async () => {
    const { prompt, log, notes, initialValues } = makePrompter([
      'postgresql://cg_app:my_inline_secret_pw@pg.acme.internal:5432/spannercg?sslmode=require',
      'team-reg',
      true,
    ]);
    const written: Array<{ profile: unknown; opts: unknown }> = [];
    const bootstrapped: RegistryConfig[] = [];
    let installed = false;

    const res = await runPostgresSetup({
      prompt,
      readConfig: () => ({}),
      writeProfile: (profile, opts) => {
        written.push({ profile, opts });
        return '/tmp/cfg/config.json';
      },
      checkPreflight: async (o) => {
        // Preflight receives the full validated URL (with inline password) to authenticate
        expect(o.postgresUrl).toContain('my_inline_secret_pw');
        return {
          ok: true,
          serverVersion: '18.7',
          serverVersionNum: 180007,
          registrySchema: 'codegraph_registry_team_reg',
        };
      },
      bootstrapRegistry: async (coords) => {
        bootstrapped.push(coords);
        return { repoCount: 2 };
      },
      installAgents: async () => {
        installed = true;
      },
      env: {},
    });

    expect(res.status).toBe('complete');
    expect(res.repoCount).toBe(2);
    expect(res.postgresUrl).toBe(
      'postgresql://cg_app@pg.acme.internal:5432/spannercg?sslmode=require'
    );
    expect(res.postgresUrl).not.toContain('my_inline_secret_pw');
    expect(initialValues[0]).toBe(DEFAULT_POSTGRES_PLACEHOLDER_URL);
    expect(written).toEqual([
      {
        profile: {
          backend: 'postgres',
          postgresUrl: 'postgresql://cg_app@pg.acme.internal:5432/spannercg?sslmode=require',
          project: 'postgres',
          instance: 'postgres',
        },
        opts: { registryDatabase: 'team-reg' },
      },
    ]);
    expect(bootstrapped[0]?.postgresUrl).toContain('my_inline_secret_pw');
    expect(installed).toBe(true);
    expect(notes.some((n) => n.body.includes('PGPASSWORD'))).toBe(true);
    expect(log.join('\n')).not.toContain('my_inline_secret_pw');
  });

  it('switches cleanly from Cloud or Omni to Postgres on disk and clears stale keys when accepted (or keeps existing when declined)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-switch-'));
    const env: NodeJS.ProcessEnv = { XDG_CONFIG_HOME: tmpDir, APPDATA: tmpDir };
    try {
      writeConnectionProfile(
        { backend: 'cloud', project: 'acme-gcp', instance: 'cg-cloud' },
        { registryDatabase: 'codegraph-registry' },
        env
      );

      // 1. Decline switch -> preserves Cloud config:
      const declined = makePrompter([false]);
      const r1 = await runPostgresSetup({
        prompt: declined.prompt,
        readConfig: () => readGlobalConfig(env),
        writeProfile: (p, o) => writeConnectionProfile(p, o, env),
        env,
      });
      expect(r1.status).toBe('complete');
      expect(readGlobalConfig(env)).toEqual({
        backend: 'cloud',
        project: 'acme-gcp',
        instance: 'cg-cloud',
        registryDatabase: 'codegraph-registry',
      });

      // 2. Accept switch -> writes stripped Postgres config and deletes project/instance:
      const accepted = makePrompter(
        [true, 'postgresql://cg_writer:DiskNeverSeesThisPw@127.0.0.1:5432/spannercg', 'codegraph-registry'],
        { omitNote: true }
      );
      const r2 = await runPostgresSetup({
        prompt: accepted.prompt,
        readConfig: () => readGlobalConfig(env),
        writeProfile: (p, o) => writeConnectionProfile(p, o, env),
        checkPreflight: async () => ({ ok: true, serverVersion: '18.7' }),
        bootstrapRegistry: async () => ({ repoCount: 0 }),
        env,
      });
      expect(r2.status).toBe('complete');
      const rawText = fs.readFileSync(globalConfigPath(env), 'utf8');
      expect(rawText).not.toContain('DiskNeverSeesThisPw');
      const rawJson = JSON.parse(rawText) as GlobalSpannerConfig;
      expect(rawJson).toEqual({
        backend: 'postgres',
        postgresUrl: 'postgresql://cg_writer@127.0.0.1:5432/spannercg',
        registryDatabase: 'codegraph-registry',
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('covers existing-Postgres confirmation, cancellations, nonInteractive notices, discrete coords, and all failure statuses without writing config', async () => {
    const noopWrite = () => '/tmp/cfg/config.json';

    // Missing writeProfile guard:
    const p0 = makePrompter([]);
    await expect(
      runPostgresSetup({
        prompt: p0.prompt,
        readConfig: () => ({}),
        writeProfile: undefined as unknown as PostgresSetupDeps['writeProfile'],
      })
    ).rejects.toThrow(/PostgresSetupDeps\.writeProfile is required/);

    // Existing Postgres -> decline "Change these settings?" -> re-runs idempotently:
    const keep = makePrompter([false, false]);
    const rKeep = await runPostgresSetup({
      prompt: keep.prompt,
      readConfig: () => ({
        backend: 'postgres',
        postgresUrl: 'postgresql://cg@localhost:5432/spannercg',
        registryDatabase: 'codegraph-registry',
      }),
      writeProfile: noopWrite,
      checkPreflight: async () => ({ ok: true, serverVersion: '18.7' }),
      bootstrapRegistry: async () => ({ repoCount: 1 }),
      installAgents: async () => {},
      env: {},
    });
    expect(rKeep.status).toBe('complete');
    expect(rKeep.repoCount).toBe(1);

    // Cancellation paths (switch confirm, change confirm, URL prompt, catalog DB prompt):
    expect(
      (
        await runPostgresSetup({
          prompt: makePrompter([POSTGRES_CANCEL]).prompt,
          readConfig: () => ({ backend: 'omni', registryDatabase: 'codegraph-registry' }),
          writeProfile: noopWrite,
          env: {},
        })
      ).status
    ).toBe('cancelled');

    expect(
      (
        await runPostgresSetup({
          prompt: makePrompter([POSTGRES_CANCEL]).prompt,
          readConfig: () => ({
            backend: 'postgres',
            postgresUrl: 'postgresql://cg@localhost:5432/spannercg',
          }),
          writeProfile: noopWrite,
          env: {},
        })
      ).status
    ).toBe('cancelled');

    expect(
      (
        await runPostgresSetup({
          prompt: makePrompter([POSTGRES_CANCEL]).prompt,
          readConfig: () => ({}),
          writeProfile: noopWrite,
          env: {},
        })
      ).status
    ).toBe('cancelled');

    expect(
      (
        await runPostgresSetup({
          prompt: makePrompter(['postgresql://cg@localhost:5432/spannercg', POSTGRES_CANCEL]).prompt,
          readConfig: () => ({}),
          writeProfile: noopWrite,
          env: {},
        })
      ).status
    ).toBe('cancelled');

    // Invalid discrete coords, missing nonInteractive URL, invalid URL, invalid registry DB:
    expect(
      (
        await runPostgresSetup({
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: noopWrite,
          discreteCoords: { host: 'localhost', port: 'bad' },
          nonInteractive: true,
          env: {},
        })
      ).status
    ).toBe('invalid-url');

    expect(
      (
        await runPostgresSetup({
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: noopWrite,
          nonInteractive: true,
          env: {},
        })
      ).status
    ).toBe('invalid-url');

    const badTyped = makePrompter(['mysql://u:pw_typed_bad@host/db', 'codegraph-registry']);
    const rBadUrl = await runPostgresSetup({
      prompt: badTyped.prompt,
      readConfig: () => ({}),
      writeProfile: noopWrite,
      env: {},
    });
    expect(rBadUrl.status).toBe('invalid-url');
    expect(badTyped.errors.join('\n')).not.toContain('pw_typed_bad');

    expect(
      (
        await runPostgresSetup({
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: noopWrite,
          postgresUrl: 'postgresql://cg@localhost:5432/spannercg',
          registryDatabase: 'public',
          nonInteractive: true,
          env: {},
        })
      ).status
    ).toBe('invalid-registry-db');

    // Preflight failures + bootstrap failure never call writeProfile:
    const written: unknown[] = [];
    const trackWrite = (p: unknown) => {
      written.push(p);
      return '/tmp/cfg/config.json';
    };

    for (const [failureKind, expectedStatus] of [
      ['unreachable', 'unreachable'],
      ['auth-failed', 'auth-failed'],
      ['unsupported-version', 'unsupported-version'],
      ['insufficient-privilege', 'insufficient-privilege'],
    ] as const) {
      const pf = makePrompter([]);
      const res = await runPostgresSetup({
        prompt: pf.prompt,
        readConfig: () => ({ backend: 'cloud', project: 'p', instance: 'i' }),
        writeProfile: trackWrite,
        postgresUrl: 'postgresql://cg:secret_pf_pw@localhost:5432/spannercg',
        nonInteractive: true,
        checkPreflight: async () => ({
          ok: false,
          failureKind,
          error: `preflight failed (${failureKind}) at postgresql://cg:secret_pf_pw@localhost:5432/spannercg`,
        }),
        env: {},
      });
      expect(res.status).toBe(expectedStatus);
      expect(pf.errors.join('\n')).not.toContain('secret_pf_pw');
    }

    const bootFail = makePrompter([]);
    const rBoot = await runPostgresSetup({
      prompt: bootFail.prompt,
      readConfig: () => ({}),
      writeProfile: trackWrite,
      postgresUrl: 'postgresql://cg:secret_boot_pw@localhost:5432/spannercg',
      nonInteractive: true,
      checkPreflight: async () => ({ ok: true, serverVersion: '18.7' }),
      bootstrapRegistry: async () => {
        throw Object.assign(
          new Error('permission denied at postgresql://cg:secret_boot_pw@localhost:5432/spannercg'),
          { code: '42501' }
        );
      },
      env: {},
    });
    expect(rBoot.status).toBe('bootstrap-failed');
    expect(bootFail.errors.join('\n')).not.toContain('secret_boot_pw');
    expect(written).toHaveLength(0);
  });
});

describe('runPostgresConnect, postgresProbeRemedy & probePostgresRegistry', () => {
  const sampleCoords: RegistryConfig = {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database: 'codegraph-registry',
    postgresUrl: 'postgresql://cg_ro@pg.acme.internal:5432/spannercg',
  };

  it('maps every probe failure code to a redacted, actionable remedy', () => {
    expect(
      postgresProbeRemedy(
        { ok: false, code: 'UNAUTHENTICATED', message: '28P01 for postgres://u:sec_rem@h:5432/d' },
        sampleCoords
      )
    ).toSatisfy((s: string) => s.includes('PGPASSWORD') && !s.includes('sec_rem'));

    expect(
      postgresProbeRemedy(
        { ok: false, code: 'PERMISSION_DENIED', message: 'permission denied for schema' },
        sampleCoords
      )
    ).toContain('GRANT SELECT ON ALL TABLES IN SCHEMA "codegraph_registry"');

    expect(
      postgresProbeRemedy({ ok: false, code: 'NOT_FOUND', message: 'missing' }, sampleCoords)
    ).toContain('does not exist');

    expect(
      postgresProbeRemedy(
        { ok: false, code: 'UNSUPPORTED_VERSION', message: 'PostgreSQL 18 or newer is required' },
        sampleCoords
      )
    ).toContain('PostgreSQL 18 or newer');

    expect(
      postgresProbeRemedy(
        { ok: false, code: 'UNAVAILABLE', message: 'connect ECONNREFUSED' },
        sampleCoords
      )
    ).toContain('Could not reach PostgreSQL');

    expect(
      postgresProbeRemedy({ ok: false, code: 'UNKNOWN', message: 'unexpected state' }, sampleCoords)
    ).toContain('unexpected state');
  });

  it('runs read-only engineer connect flow across interactive, switch, reconfigure, cancel, and probe/preflight failures', async () => {
    const p0 = makePrompter([]);
    await expect(
      runPostgresConnect({
        prompt: p0.prompt,
        readConfig: () => ({}),
        writeProfile: undefined as unknown as PostgresConnectDeps['writeProfile'],
      })
    ).rejects.toThrow(/PostgresConnectDeps\.writeProfile is required/);

    // 1. Fresh interactive connect: strips password before saving config, installs agents:
    const written: Array<{ profile: unknown; opts: unknown }> = [];
    let agentsInstalled = false;
    const fresh = makePrompter(
      ['postgresql://cg_ro:ro_secret_connect@pg.acme.internal:5432/spannercg', 'codegraph-registry', true],
      { omitNote: true }
    );
    const rFresh = await runPostgresConnect({
      prompt: fresh.prompt,
      readConfig: () => ({}),
      writeProfile: (profile, opts) => {
        written.push({ profile, opts });
        return '/tmp/cfg/config.json';
      },
      probe: async (coords) => {
        expect(coords.postgresUrl).toContain('ro_secret_connect');
        return { ok: true, repoCount: 1 };
      },
      installAgents: async () => {
        agentsInstalled = true;
      },
      env: {},
    });
    expect(rFresh.status).toBe('complete');
    expect(rFresh.repoCount).toBe(1);
    expect(agentsInstalled).toBe(true);
    expect(written).toEqual([
      {
        profile: {
          backend: 'postgres',
          postgresUrl: 'postgresql://cg_ro@pg.acme.internal:5432/spannercg',
          project: 'postgres',
          instance: 'postgres',
        },
        opts: { registryDatabase: 'codegraph-registry' },
      },
    ]);
    expect(fresh.log.join('\n')).not.toContain('ro_secret_connect');

    // 2. Existing Omni config -> decline switch -> keeps Omni without probing:
    const declineSwitch = makePrompter([false]);
    const rDecline = await runPostgresConnect({
      prompt: declineSwitch.prompt,
      readConfig: () => ({ backend: 'omni', registryDatabase: 'codegraph-registry' }),
      writeProfile: () => '/tmp/cfg/config.json',
      probe: async () => {
        throw new Error('must not probe when switch is declined');
      },
      env: {},
    });
    expect(rDecline.status).toBe('complete');

    // 3. Existing Postgres config -> confirm without re-asking:
    const existingPg = makePrompter([false, false]);
    const rExisting = await runPostgresConnect({
      prompt: existingPg.prompt,
      readConfig: () => ({
        backend: 'postgres',
        postgresUrl: 'postgresql://cg_ro@pg.acme.internal:5432/spannercg',
        registryDatabase: 'codegraph-registry',
      }),
      writeProfile: () => '/tmp/cfg/config.json',
      probe: async () => ({ ok: true, repoCount: 4 }),
      installAgents: async () => {},
      env: {},
    });
    expect(rExisting.status).toBe('complete');
    expect(rExisting.repoCount).toBe(4);
    expect(existingPg.log.filter((l) => l.startsWith('text:'))).toHaveLength(0);

    // 4. Cancel paths, missing URL, invalid discrete coords, invalid URL, invalid registry DB:
    expect(
      (
        await runPostgresConnect({
          prompt: makePrompter([POSTGRES_CANCEL]).prompt,
          readConfig: () => ({ backend: 'cloud', instance: 'i' }),
          writeProfile: () => '/tmp/cfg/config.json',
          env: {},
        })
      ).status
    ).toBe('cancelled');

    expect(
      (
        await runPostgresConnect({
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          discreteCoords: { host: 'localhost', port: 0 },
          nonInteractive: true,
          env: {},
        })
      ).status
    ).toBe('invalid-url');

    expect(
      (
        await runPostgresConnect({
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          nonInteractive: true,
          env: {},
        })
      ).status
    ).toBe('invalid-url');

    expect(
      (
        await runPostgresConnect({
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          postgresUrl: 'postgresql://cg_ro@localhost:5432/spannercg',
          registryDatabase: 'information_schema',
          nonInteractive: true,
          env: {},
        })
      ).status
    ).toBe('invalid-registry-db');

    // 5. Preflight failure & probe failure never persist config:
    let wroteOnFail = false;
    const failWrite = () => {
      wroteOnFail = true;
      return '/tmp/cfg/config.json';
    };

    for (const fk of [
      'auth-failed',
      'insufficient-privilege',
      'registry-not-found',
      'unsupported-version',
      'unreachable',
    ] as const) {
      const rPreFail = await runPostgresConnect({
        prompt: makePrompter([]).prompt,
        readConfig: () => ({ backend: 'cloud', instance: 'i' }),
        writeProfile: failWrite,
        postgresUrl: 'postgresql://cg_ro:pw_pre@localhost:5432/spannercg',
        nonInteractive: true,
        checkPreflight: async () => ({
          ok: false,
          failureKind: fk,
          error: `preflight ${fk}`,
        }),
        probe: async () => ({ ok: true, repoCount: 0 }),
        env: {},
      });
      expect(rPreFail.status).toBe('probe-failed');
    }

    const rProbeFail = await runPostgresConnect({
      prompt: makePrompter([]).prompt,
      readConfig: () => ({}),
      writeProfile: failWrite,
      postgresUrl: 'postgresql://cg_ro:pw_probe@localhost:5432/spannercg',
      nonInteractive: true,
      probe: async () => ({
        ok: false,
        code: 'PERMISSION_DENIED',
        message: 'permission denied for table repos',
      }),
      env: {},
    });
    expect(rProbeFail.status).toBe('probe-failed');
    expect(rProbeFail.code).toBe('PERMISSION_DENIED');
    expect(wroteOnFail).toBe(false);

    // 6. probePostgresRegistry classifies success, timeout, auth, permission, not-found, unavailable, and invalid URL cleanly:
    const okProbe = await probePostgresRegistry(sampleCoords, 5_000, () => ({
      listRepos: async () => [{ repo_id: 'acme/a' } as never, { repo_id: 'acme/b' } as never],
      close: async () => {},
    }));
    expect(okProbe).toEqual({ ok: true, repoCount: 2 });

    const timeoutProbe = await probePostgresRegistry(sampleCoords, 15, () => ({
      listRepos: () => new Promise(() => {}),
      close: async () => {},
    }));
    expect(timeoutProbe).toMatchObject({ ok: false, code: 'UNAVAILABLE' });

    for (const [errObj, expectedCode] of [
      [Object.assign(new Error('password authentication failed'), { code: '28P01', grpcCode: 16 }), 'UNAUTHENTICATED'],
      [Object.assign(new Error('permission denied for schema'), { code: '42501', grpcCode: 7 }), 'PERMISSION_DENIED'],
      [Object.assign(new Error('relation does not exist'), { code: '42P01', grpcCode: 5 }), 'NOT_FOUND'],
      [Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED', grpcCode: 14 }), 'UNAVAILABLE'],
    ] as const) {
      const pRes = await probePostgresRegistry(sampleCoords, 5_000, () => ({
        listRepos: async () => {
          throw errObj;
        },
        close: async () => {},
      }));
      expect(pRes).toMatchObject({ ok: false, code: expectedCode });
    }

    const badProbe = await probePostgresRegistry({
      backend: 'postgres',
      instance: 'postgres',
      database: 'codegraph-registry',
      postgresUrl: 'mysql://ro:probe_secret_pw@localhost:3306/db',
    });
    expect(badProbe.ok).toBe(false);
    if (!badProbe.ok) {
      expect(badProbe.message).not.toContain('probe_secret_pw');
    }
  });
});

describe('cross-backend switching, ambient PG* TTY precedence, masked password prompt & CLI adapters', () => {
  it('switches Postgres -> Cloud via runEngineerSetup/writeGlobalConfig and Omni -> Postgres cleanly without corrupting config.json', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-xswitch-'));
    const env: NodeJS.ProcessEnv = { XDG_CONFIG_HOME: tmpDir, APPDATA: tmpDir };
    try {
      // 1. Start on Postgres:
      writeConnectionProfile(
        {
          backend: 'postgres',
          postgresUrl: 'postgresql://cg_user:never_save_pw@pg.acme.internal:5432/spannercg',
          project: 'postgres',
          instance: 'postgres',
        },
        { registryDatabase: 'team-reg' },
        env
      );
      // Partial metadata update on Postgres preserves stripped postgresUrl:
      writeGlobalConfig({ registryDatabase: 'team-reg-v2' }, env);
      expect(readGlobalConfig(env)).toEqual({
        backend: 'postgres',
        postgresUrl: 'postgresql://cg_user@pg.acme.internal:5432/spannercg',
        registryDatabase: 'team-reg-v2',
      });

      // 2. End-to-end `runEngineerSetup` switching Postgres -> Cloud (which spreads `{ ...existing, backend: 'cloud' }`):
      const engPrompt = makePrompter([]);
      const engRes = await runEngineerSetup({
        prompt: engPrompt.prompt,
        readConfig: () => readGlobalConfig(env),
        writeConfig: (next) => writeGlobalConfig(next, env),
        activeAccounts: async () => ['dev@acme.com'],
        probe: async () => ({ ok: true, repoCount: 3 }),
        project: 'acme-cloud-proj',
        instance: 'cg-cloud-inst',
        nonInteractive: true,
      });
      expect(engRes.status).toBe('complete');

      const cloudDisk = JSON.parse(fs.readFileSync(globalConfigPath(env), 'utf8')) as Record<
        string,
        unknown
      >;
      expect(cloudDisk).toEqual({
        backend: 'cloud',
        project: 'acme-cloud-proj',
        instance: 'cg-cloud-inst',
        registryDatabase: 'team-reg-v2',
      });
      expect(cloudDisk).not.toHaveProperty('postgresUrl');
      expect(resolveConnectionProfile(env)).toEqual({
        profile: {
          backend: 'cloud',
          project: 'acme-cloud-proj',
          instance: 'cg-cloud-inst',
        },
        source: 'file',
        registryDatabase: 'team-reg-v2',
      });

      // 3. Also verify legacy `wizard.ts`-style write without explicit `backend: 'cloud'`:
      writeConnectionProfile(
        {
          backend: 'postgres',
          postgresUrl: 'postgresql://cg_user@pg.acme.internal:5432/spannercg',
          project: 'postgres',
          instance: 'postgres',
        },
        { registryDatabase: 'team-reg-v2' },
        env
      );
      writeGlobalConfig(
        {
          ...readGlobalConfig(env),
          backend: undefined,
          project: 'acme-wiz-proj',
          instance: 'cg-wiz-inst',
        },
        env
      );
      const wizDisk = JSON.parse(fs.readFileSync(globalConfigPath(env), 'utf8')) as Record<
        string,
        unknown
      >;
      expect(wizDisk).not.toHaveProperty('postgresUrl');
      expect(wizDisk).not.toHaveProperty('backend');
      expect(resolveConnectionProfile(env)?.profile).toEqual({
        backend: 'cloud',
        project: 'acme-wiz-proj',
        instance: 'cg-wiz-inst',
      });

      // 4. Omni -> Postgres nonInteractive switch logs notice and clears `endpoint` on disk:
      writeConnectionProfile(
        {
          backend: 'omni',
          endpoint: 'localhost:15000',
          project: 'default',
          instance: 'default',
        },
        { registryDatabase: 'omni-reg' },
        env
      );
      const omniSwitchPrompt = makePrompter([]);
      const omniToPg = await runPostgresSetup({
        prompt: omniSwitchPrompt.prompt,
        readConfig: () => readGlobalConfig(env),
        writeProfile: (p, o) => writeConnectionProfile(p, o, env),
        postgresUrl: 'postgresql://cg_writer:secret_omni_sw@pg.acme.internal:5432/spannercg',
        registryDatabase: 'main-reg',
        nonInteractive: true,
        checkPreflight: async () => ({ ok: true, serverVersion: '18.7' }),
        bootstrapRegistry: async () => ({ repoCount: 0 }),
        env,
      });
      expect(omniToPg.status).toBe('complete');
      expect(omniSwitchPrompt.log.join('\n')).toContain(
        'Switching machine configuration from local Spanner Omni (omni @ localhost:15000) to PostgreSQL.'
      );
      const pgDisk = JSON.parse(fs.readFileSync(globalConfigPath(env), 'utf8')) as Record<
        string,
        unknown
      >;
      expect(pgDisk).toEqual({
        backend: 'postgres',
        postgresUrl: 'postgresql://cg_writer@pg.acme.internal:5432/spannercg',
        registryDatabase: 'main-reg',
      });
      expect(pgDisk).not.toHaveProperty('endpoint');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('keeps ambient discrete PG* env from forcing nonInteractive on a TTY or overriding persisted config.json without --reconfigure', async () => {
    const ambientPgEnv: NodeJS.ProcessEnv = {
      PGHOST: 'ambient-local.internal',
      PGPORT: '5439',
      PGDATABASE: 'ambient_db',
      PGUSER: 'ambient_user',
    };

    // 1. On a TTY, ambient PGHOST does NOT force nonInteractive:
    expect(resolvePostgresSetupNonInteractive({}, ambientPgEnv, true, false)).toBe(false);
    expect(resolvePostgresSetupNonInteractive({}, ambientPgEnv, true, true)).toBe(false);
    expect(resolvePostgresConnectNonInteractive({}, ambientPgEnv, true)).toBe(false);
    // Explicit URL or non-TTY DOES force nonInteractive:
    expect(
      resolvePostgresSetupNonInteractive(
        { postgresUrl: 'postgresql://u@h:5432/d' },
        ambientPgEnv,
        true,
        false
      )
    ).toBe(true);
    expect(resolvePostgresSetupNonInteractive({}, ambientPgEnv, false, false)).toBe(true);
    expect(resolvePostgresConnectNonInteractive({}, ambientPgEnv, false)).toBe(true);

    // 2. Interactive TTY with existing `config.json` + ambient `PGHOST`: prompts "Change these settings?" and keeps persisted URL when declined!
    const existingCfg: GlobalSpannerConfig = {
      backend: 'postgres',
      postgresUrl: 'postgresql://prod_user@rds-prod.acme.internal:5432/spannercg',
      registryDatabase: 'prod-reg',
    };
    const ttyDecline = makePrompter([false, false]);
    const rTtyKeep = await runPostgresSetup({
      prompt: ttyDecline.prompt,
      readConfig: () => existingCfg,
      writeProfile: () => '/tmp/cfg/config.json',
      checkPreflight: async (o) => {
        expect(o.postgresUrl).toBe(existingCfg.postgresUrl);
        return { ok: true, serverVersion: '18.7' };
      },
      bootstrapRegistry: async () => ({ repoCount: 2 }),
      installAgents: async () => {},
      nonInteractive: false,
      env: ambientPgEnv,
    });
    expect(rTtyKeep.status).toBe('complete');
    expect(rTtyKeep.postgresUrl).toBe(existingCfg.postgresUrl);
    expect(ttyDecline.log.some((l) => l.includes('confirm:Change these settings?'))).toBe(true);

    // 3. Non-interactive without `--reconfigure`: persisted `config.json` still outranks ambient `PGHOST`:
    const rNonTtyKeep = await runPostgresConnect({
      prompt: makePrompter([]).prompt,
      readConfig: () => existingCfg,
      writeProfile: () => '/tmp/cfg/config.json',
      probe: async (coords) => {
        expect(coords.postgresUrl).toBe(existingCfg.postgresUrl);
        return { ok: true, repoCount: 2 };
      },
      nonInteractive: true,
      env: ambientPgEnv,
    });
    expect(rNonTtyKeep.status).toBe('complete');
    expect(rNonTtyKeep.postgresUrl).toBe(existingCfg.postgresUrl);

    // 4. With `--reconfigure` on TTY: prefills prompt initialValue from ambient `PG*` defaults!
    const reconfPrompt = makePrompter(['', 'prod-reg']);
    const rReconf = await runPostgresSetup({
      prompt: reconfPrompt.prompt,
      readConfig: () => existingCfg,
      writeProfile: () => '/tmp/cfg/config.json',
      reconfigure: true,
      checkPreflight: async () => ({ ok: true, serverVersion: '18.7' }),
      bootstrapRegistry: async () => ({ repoCount: 0 }),
      nonInteractive: false,
      env: ambientPgEnv,
    });
    expect(rReconf.status).toBe('complete');
    expect(reconfPrompt.initialValues[0]).toBe(
      'postgresql://ambient_user@ambient-local.internal:5439/ambient_db'
    );
    expect(rReconf.postgresUrl).toBe(
      'postgresql://ambient_user@ambient-local.internal:5439/ambient_db'
    );

    // 5. Non-interactive `reconfigure: true` without explicit URL or ambient PG* falls back to `existing.postgresUrl`:
    const rSetupReconfFallback = await runPostgresSetup({
      prompt: makePrompter([]).prompt,
      readConfig: () => existingCfg,
      writeProfile: () => '/tmp/cfg/config.json',
      reconfigure: true,
      nonInteractive: true,
      checkPreflight: async (o) => {
        expect(o.postgresUrl).toBe(existingCfg.postgresUrl);
        return { ok: true, serverVersion: '18.7' };
      },
      bootstrapRegistry: async () => ({ repoCount: 2 }),
      env: {},
    });
    expect(rSetupReconfFallback.status).toBe('complete');
    expect(rSetupReconfFallback.postgresUrl).toBe(existingCfg.postgresUrl);

    const rConnectReconfFallback = await runPostgresConnect({
      prompt: makePrompter([]).prompt,
      readConfig: () => existingCfg,
      writeProfile: () => '/tmp/cfg/config.json',
      reconfigure: true,
      nonInteractive: true,
      probe: async (coords) => {
        expect(coords.postgresUrl).toBe(existingCfg.postgresUrl);
        return { ok: true, repoCount: 2 };
      },
      env: {},
    });
    expect(rConnectReconfFallback.status).toBe('complete');
    expect(rConnectReconfFallback.postgresUrl).toBe(existingCfg.postgresUrl);

    // 6. Invalid ambient PGPORT in nonInteractive fresh run fails cleanly with invalid-url:
    expect(
      (
        await runPostgresSetup({
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          nonInteractive: true,
          env: { PGHOST: 'localhost', PGPORT: 'not-a-port' },
        })
      ).status
    ).toBe('invalid-url');
    expect(
      (
        await runPostgresConnect({
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          nonInteractive: true,
          env: { PGHOST: 'localhost', PGPORT: 'not-a-port' },
        })
      ).status
    ).toBe('invalid-url');
  });

  it('prompts via masked prompt.password in interactive mode when no password is in URL/env, while stripping secrets before writing config.json', async () => {
    // 1. Setup with masked password containing `@`, `#`, `%`, `!` (injected via `?password=`, never synthesizes `url.username`, keeps sanitizedUrl clean):
    const writtenSetup: unknown[] = [];
    const maskedSetup = makePrompter(
      ['postgresql://pg.acme.internal:5432/spannercg', 'codegraph-registry', 'Masked@Secret#42%9!'],
      { withPassword: true }
    );
    const rSetup = await runPostgresSetup({
      prompt: maskedSetup.prompt,
      readConfig: () => ({}),
      writeProfile: (p) => {
        writtenSetup.push(p);
        return '/tmp/cfg/config.json';
      },
      checkPreflight: async (o) => {
        const parsedAuth = new URL(o.postgresUrl);
        expect(parsedAuth.username).toBe('');
        expect(parsedAuth.searchParams.get('password')).toBe('Masked@Secret#42%9!');
        const decomposed = decomposePostgresPoolConfig(o.postgresUrl, { env: {} });
        expect(decomposed.poolConfig.password).toBe('Masked@Secret#42%9!');
        return { ok: true, serverVersion: '18.7' };
      },
      bootstrapRegistry: async (coords) => {
        const parsedAuth = new URL(coords.postgresUrl!);
        expect(parsedAuth.searchParams.get('password')).toBe('Masked@Secret#42%9!');
        return { repoCount: 0 };
      },
      env: {},
    });
    expect(rSetup.status).toBe('complete');
    expect(rSetup.postgresUrl).toBe('postgresql://pg.acme.internal:5432/spannercg');
    expect(JSON.stringify(writtenSetup)).not.toContain('Masked');
    expect(maskedSetup.log.some((l) => l.startsWith('password:'))).toBe(true);
    expect(maskedSetup.log.join('\n')).not.toContain('Masked');

    // 1b. `?user=alice` URL + masked password preserves `user: 'alice'` (never shadowed by synthesized `url.username`)
    // and strips `?password=` while preserving `?user=alice` on persisted `config.json`:
    const queryUserPrompt = makePrompter(
      ['postgresql://db.internal:5432/cg?user=alice', 'codegraph-registry', 'AliceMaskedPw!'],
      { withPassword: true }
    );
    const rQueryUser = await runPostgresConnect({
      prompt: queryUserPrompt.prompt,
      readConfig: () => ({}),
      writeProfile: () => '/tmp/cfg/config.json',
      probe: async (coords) => {
        const decomposed = decomposePostgresPoolConfig(coords.postgresUrl!, { env: {} });
        expect(decomposed.poolConfig.user).toBe('alice');
        expect(decomposed.poolConfig.password).toBe('AliceMaskedPw!');
        return { ok: true, repoCount: 1 };
      },
      env: {},
    });
    expect(rQueryUser.status).toBe('complete');
    expect(rQueryUser.postgresUrl).toBe('postgresql://db.internal:5432/cg?user=alice');

    // 1c. Empty-host Unix-socket URLs (`postgresql:///cg?host=/var/run/postgresql` and `postgresql://alice@/cg?host=/var/run/postgresql`)
    // retain the masked password via `?password=` without WHATWG empty-hostname userinfo drop:
    for (const [sockInput, expectedUser] of [
      ['postgresql:///cg?host=/var/run/postgresql', 'postgres'],
      ['postgresql://alice@/cg?host=/var/run/postgresql', 'alice'],
    ] as const) {
      const sockPrompt = makePrompter([sockInput, 'codegraph-registry', 'SockMaskedPw#7'], {
        withPassword: true,
      });
      const rSock = await runPostgresConnect({
        prompt: sockPrompt.prompt,
        readConfig: () => ({}),
        writeProfile: () => '/tmp/cfg/config.json',
        probe: async (coords) => {
          const decomposed = decomposePostgresPoolConfig(coords.postgresUrl!, { env: {} });
          expect(decomposed.poolConfig.host).toBe('/var/run/postgresql');
          expect(decomposed.poolConfig.user).toBe(expectedUser);
          expect(decomposed.poolConfig.password).toBe('SockMaskedPw#7');
          return { ok: true, repoCount: 0 };
        },
        env: {},
      });
      expect(rSock.status).toBe('complete');
      expect(rSock.postgresUrl).not.toContain('SockMaskedPw');
    }

    // 2. Connect with empty masked password submission (trust/peer/.pgpass mode):
    const emptyPwConnect = makePrompter(
      ['postgresql://ro_user@localhost:5432/spannercg', 'codegraph-registry', ''],
      { withPassword: true }
    );
    const rEmptyPw = await runPostgresConnect({
      prompt: emptyPwConnect.prompt,
      readConfig: () => ({}),
      writeProfile: () => '/tmp/cfg/config.json',
      probe: async (coords) => {
        expect(coords.postgresUrl).toBe('postgresql://ro_user@localhost:5432/spannercg');
        return { ok: true, repoCount: 1 };
      },
      env: {},
    });
    expect(rEmptyPw.status).toBe('complete');

    // 3. Cancel at masked password prompt on both setup and connect:
    const cancelSetupPw = makePrompter(
      ['postgresql://u@localhost:5432/spannercg', 'codegraph-registry', POSTGRES_CANCEL],
      { withPassword: true }
    );
    expect(
      (
        await runPostgresSetup({
          prompt: cancelSetupPw.prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          env: {},
        })
      ).status
    ).toBe('cancelled');

    const cancelConnectPw = makePrompter(
      ['postgresql://u@localhost:5432/spannercg', 'codegraph-registry', POSTGRES_CANCEL],
      { withPassword: true }
    );
    expect(
      (
        await runPostgresConnect({
          prompt: cancelConnectPw.prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          env: {},
        })
      ).status
    ).toBe('cancelled');

    // 4. Masked password prompt is skipped when PGPASSWORD or SPANNERCG_POSTGRES_PASSWORD_CMD is set:
    const skipWhenEnvPw = makePrompter(
      ['postgresql://u@localhost:5432/spannercg', 'codegraph-registry'],
      { withPassword: true }
    );
    const rSkipped = await runPostgresConnect({
      prompt: skipWhenEnvPw.prompt,
      readConfig: () => ({}),
      writeProfile: () => '/tmp/cfg/config.json',
      probe: async () => ({ ok: true, repoCount: 0 }),
      env: { PGPASSWORD: 'already_in_env' },
    });
    expect(rSkipped.status).toBe('complete');
    expect(skipWhenEnvPw.log.some((l) => l.startsWith('password:'))).toBe(false);
  });

  it('exercises tryHandlePostgresSetupCli & tryHandlePostgresConnectCli routing, Cloud connect non-hijack, and exit-code mapping', async () => {
    const unusedClack: ClackImporter = async () => {
      throw new Error('clack must not be loaded when prompt is injected or unhandled');
    };

    // 1. Explicit Cloud connect (`setup --backend cloud` or interactive picker -> `backend: 'cloud'`)
    // MUST return `false` even when `config.json` is Postgres AND `SPANNERCG_POSTGRES_URL` is set!
    const pgEnvWithUrl: NodeJS.ProcessEnv = {
      SPANNERCG_POSTGRES_URL: 'postgresql://u:pw@pg.acme.internal:5432/spannercg',
    };
    const pgExisting: GlobalSpannerConfig = {
      backend: 'postgres',
      postgresUrl: 'postgresql://u@pg.acme.internal:5432/spannercg',
      registryDatabase: 'codegraph-registry',
    };
    expect(
      validatePostgresConnectFlags({ backend: 'cloud' }, pgEnvWithUrl, pgExisting)
    ).toEqual({ handled: false });

    const cloudHandled = await tryHandlePostgresConnectCli(
      { backend: 'cloud' },
      unusedClack,
      {
        env: pgEnvWithUrl,
        stdinIsTTY: true,
        readConfig: () => pgExisting,
        writeProfile: () => '/tmp/cfg/config.json',
      }
    );
    expect(cloudHandled).toBe(false);

    // Unhandled Cloud setup also returns `false`:
    expect(
      await tryHandlePostgresSetupCli(
        { backend: 'cloud', project: 'p', instance: 'i' },
        unusedClack,
        false,
        {
          env: {},
          stdinIsTTY: false,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
        }
      )
    ).toBe(false);

    // 2. Invalid setup & connect flags write redacted error to stderr and set exitCode = 1:
    const stderrLines: string[] = [];
    const exitCodes: number[] = [];
    expect(
      await tryHandlePostgresSetupCli(
        { backend: 'postgres', project: 'gcp-proj' },
        unusedClack,
        false,
        {
          env: {},
          stdinIsTTY: false,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          writeStderr: (s) => stderrLines.push(s),
          setExitCode: (c) => exitCodes.push(c),
        }
      )
    ).toBe(true);
    expect(exitCodes).toEqual([1]);
    expect(stderrLines.join('')).toContain('Cannot combine PostgreSQL setup');

    stderrLines.length = 0;
    exitCodes.length = 0;
    expect(
      await tryHandlePostgresConnectCli(
        { backend: 'omni' },
        unusedClack,
        {
          env: {},
          stdinIsTTY: false,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          writeStderr: (s) => stderrLines.push(s),
          setExitCode: (c) => exitCodes.push(c),
        }
      )
    ).toBe(true);
    expect(exitCodes).toEqual([1]);
    expect(stderrLines.join('')).toContain('single-machine only');

    // 3. Interactive picker setup (`fromInteractivePicker = true`) passes `nonInteractive: false` on TTY
    // and maps `'complete'` / `'cancelled'` -> no exitCode vs failure -> `exitCode = 1`:
    let seenNonInteractive: boolean | undefined;
    exitCodes.length = 0;
    expect(
      await tryHandlePostgresSetupCli(
        { backend: 'postgres' },
        unusedClack,
        true,
        {
          env: { PGHOST: 'rds.internal' },
          stdinIsTTY: true,
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          setExitCode: (c) => exitCodes.push(c),
          runSetupImpl: async (d) => {
            seenNonInteractive = d.nonInteractive;
            return { status: 'complete' };
          },
        }
      )
    ).toBe(true);
    expect(seenNonInteractive).toBe(false);
    expect(exitCodes).toEqual([]);

    expect(
      await tryHandlePostgresSetupCli(
        { backend: 'postgres', postgresUrl: 'postgresql://u@h:5432/d' },
        unusedClack,
        false,
        {
          env: {},
          stdinIsTTY: false,
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          setExitCode: (c) => exitCodes.push(c),
          runSetupImpl: async () => ({ status: 'unreachable', message: 'down' }),
        }
      )
    ).toBe(true);
    expect(exitCodes).toEqual([1]);

    // 4. Connect CLI success vs failure exit-code mapping:
    exitCodes.length = 0;
    expect(
      await tryHandlePostgresConnectCli(
        { backend: 'postgres' },
        unusedClack,
        {
          env: { PGHOST: 'rds.internal' },
          stdinIsTTY: true,
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          setExitCode: (c) => exitCodes.push(c),
          runConnectImpl: async (d) => {
            expect(d.nonInteractive).toBe(false);
            return { status: 'cancelled' };
          },
        }
      )
    ).toBe(true);
    expect(exitCodes).toEqual([]);

    expect(
      await tryHandlePostgresConnectCli(
        { backend: 'postgres', postgresUrl: 'postgresql://ro@h:5432/d' },
        unusedClack,
        {
          env: {},
          stdinIsTTY: false,
          prompt: makePrompter([]).prompt,
          readConfig: () => ({}),
          writeProfile: () => '/tmp/cfg/config.json',
          setExitCode: (c) => exitCodes.push(c),
          runConnectImpl: async () => ({ status: 'probe-failed', code: 'UNAVAILABLE', message: 'down' }),
        }
      )
    ).toBe(true);
    expect(exitCodes).toEqual([1]);
  });
});

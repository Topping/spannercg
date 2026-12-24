/**
 * PostgreSQL Parity Port of `__tests__/omni-setup.test.ts`
 * (`__tests__/postgres-setup-pg.test.ts`).
 *
 * Exercises `spannercg setup --backend postgres`, `runPostgresSetup`,
 * `checkPostgresSetupPreflight`, `preflightSpanner`, and `collectPortalData` /
 * `spannercg status` against a LIVE PostgreSQL 18+ server (`pgEnv.appUrl` &
 * `pgEnv.readerUrl`) with `egress-guard.cjs`, poisoned ADC, and a poison
 * `gcloud` binary in `PATH` (`REQ-ISO-01`, `REQ-AWS-01`, `REQ-SEC-02..03`).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { __clearAttachCachesForTests, resolveRegistryCoords } from '../src/db/attach-resolver';
import { authErrorHint, classifySpannerError, preflightSpanner } from '../src/db/spanner-preflight';
import { SpannerStore } from '../src/db/spanner-store';
import { stripPostgresUrlCredentials, toPgRegistrySchema } from '../src/backends/postgres/pg-ident';
import { collectPortalData } from '../src/portal/collect';
import { renderPortal } from '../src/portal/render';
import { renderInstanceStatus } from '../src/portal/text-status';
import { RegistryStore } from '../src/registry/registry-store';
import { globalConfigPath, readGlobalConfig, writeConnectionProfile } from '../src/setup/global-config';
import {
  createScopedPgPool,
  describePg,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const CLI_BIN = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function getClosedLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function extractPasswordFromUrl(rawUrl: string): string {
  const u = new URL(rawUrl);
  return u.password ? decodeURIComponent(u.password) : '';
}

function createPoisonGcloudBin(dir: string, markerFile: string): string {
  fs.mkdirSync(dir, { recursive: true });
  if (process.platform === 'win32') {
    const bat = path.join(dir, 'gcloud.cmd');
    fs.writeFileSync(bat, `@echo invoked > "${markerFile}"\r\n@exit /b 99\r\n`);
    return dir;
  }
  const sh = path.join(dir, 'gcloud');
  fs.writeFileSync(
    sh,
    `#!/bin/sh\necho "POISON_GCLOUD_INVOKED: $*" >> "${markerFile}"\nexit 99\n`,
    { mode: 0o755 }
  );
  return dir;
}

describePg('spannercg setup --backend postgres (live PostgreSQL 18+)', () => {
  let pgEnv!: PgTestEnvironment;
  let tmpRoot = '';
  let poisonBinDir = '';
  let gcloudMarker = '';
  let egressLog = '';
  const createdRegDbs: string[] = [];
  const createdGraphDbs: string[] = [];

  const runTag = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;

  beforeAll(async () => {
    pgEnv = await requirePg();
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-setup-e2e-'));
    gcloudMarker = path.join(tmpRoot, 'poison-gcloud-invoked.log');
    poisonBinDir = createPoisonGcloudBin(path.join(tmpRoot, 'poison-bin'), gcloudMarker);
    egressLog = path.join(tmpRoot, 'egress-violations.jsonl');
  });

  afterAll(async () => {
    __clearAttachCachesForTests();
    if (pgEnv) {
      for (const gdb of createdGraphDbs) {
        const g = SpannerStore.open({
          backend: 'postgres',
          instance: 'postgres',
          database: gdb,
          postgresUrl: pgEnv.appUrl,
        });
        await g.dropDatabase().catch(() => undefined);
        await g.close().catch(() => undefined);
      }
      for (const rdb of createdRegDbs) {
        const r = RegistryStore.open({
          backend: 'postgres',
          instance: 'postgres',
          database: rdb,
          postgresUrl: pgEnv.appUrl,
        });
        await r.dropDatabase().catch(() => undefined);
        await r.close().catch(() => undefined);
      }
    }
    if (tmpRoot) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  function buildChildEnv(xdgHome: string, overrides?: Record<string, string | undefined>): NodeJS.ProcessEnv {
    const clean: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (
        k.startsWith('SPANNERCG_SPANNER_') ||
        k.startsWith('SPANNERCG_REGISTRY_') ||
        k === 'SPANNERCG_BACKEND' ||
        k === 'SPANNERCG_POSTGRES_URL' ||
        k === 'SPANNERCG_POSTGRES_PASSWORD_CMD' ||
        k.startsWith('PG')
      ) {
        continue;
      }
      clean[k] = v;
    }
    const existingNodeOpts = clean.NODE_OPTIONS ? `${clean.NODE_OPTIONS} ` : '';
    const merged: NodeJS.ProcessEnv = {
      ...clean,
      PATH: `${poisonBinDir}${path.delimiter}${clean.PATH ?? ''}`,
      XDG_CONFIG_HOME: xdgHome,
      APPDATA: xdgHome,
      GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-setup-no-adc.json',
      SPANNERCG_TELEMETRY: '0',
      SPANNERCG_NO_UPDATE_CHECK: '1',
      SPANNERCG_NO_DAEMON: '1',
      SPANNERCG_NO_WATCHDOG: '1',
      SPANNERCG_WASM_RELAUNCHED: '1',
      ...(isLoopback(pgEnv.host)
        ? {
            NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
            SPANNERCG_EGRESS_LOG: egressLog,
          }
        : {}),
      ...overrides,
    };
    for (const [k, v] of Object.entries(merged)) {
      if (v === undefined) delete merged[k];
    }
    return merged;
  }

  function execCli(
    args: string[],
    xdgHome: string,
    opts?: { cwd?: string; env?: Record<string, string | undefined> }
  ): { status: number; stdout: string; stderr: string; combined: string } {
    try {
      const stdout = execFileSync(process.execPath, [CLI_BIN, ...args], {
        cwd: opts?.cwd ?? tmpRoot,
        encoding: 'utf8',
        env: buildChildEnv(xdgHome, opts?.env),
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 90_000,
      });
      return { status: 0, stdout, stderr: '', combined: stdout };
    } catch (err) {
      const e = err as { status?: number; stdout?: string | Buffer; stderr?: string | Buffer };
      const stdout = String(e.stdout ?? '');
      const stderr = String(e.stderr ?? '');
      return {
        status: e.status ?? 1,
        stdout,
        stderr,
        combined: `${stdout}\n${stderr}`,
      };
    }
  }

  it('bootstraps shared catalog schema, persists strictly non-secret config.json (REQ-SEC-02), and re-runs idempotently via PGPASSWORD & discrete PG* env', async () => {
    const xdgHome = fs.mkdtempSync(path.join(tmpRoot, 'xdg-happy-'));
    const regDb = `reg-setup-${runTag}`;
    const regSchema = toPgRegistrySchema(regDb);
    createdRegDbs.push(regDb);

    // Pre-seed a Cloud Spanner config on disk to verify switch-safe overwrite on `--backend postgres`:
    const envObj = { XDG_CONFIG_HOME: xdgHome, APPDATA: xdgHome };
    writeConnectionProfile(
      { backend: 'cloud', project: 'stale-gcp-proj', instance: 'stale-spanner-inst' },
      { registryDatabase: 'old-reg' },
      envObj
    );

    const appPassword = extractPasswordFromUrl(pgEnv.appUrl);
    expect(appPassword.length).toBeGreaterThan(0);

    // 1. Run `spannercg setup --backend postgres --postgres-url <appUrl> --registry-db <regDb>`
    const first = execCli(
      ['setup', '--backend', 'postgres', '--postgres-url', pgEnv.appUrl, '--registry-db', regDb],
      xdgHome
    );
    expect(first.status).toBe(0);
    expect(first.combined).toContain(
      'Switching machine configuration from Google Cloud Spanner (instance stale-spanner-inst) to PostgreSQL.'
    );
    expect(first.combined).toContain(`postgres @ ${pgEnv.host}:${pgEnv.port}/${pgEnv.database}`);
    expect(first.combined).toContain(regSchema);
    expect(first.combined).toContain('0 repositories');
    // Plaintext password MUST NEVER appear anywhere in stdout or stderr:
    expect(first.combined).not.toContain(appPassword);

    // 2. Inspect raw config.json bytes on disk: zero password, zero stale Cloud/Omni keys!
    const cfgFile = globalConfigPath(envObj);
    expect(fs.existsSync(cfgFile)).toBe(true);
    const rawDiskText = fs.readFileSync(cfgFile, 'utf8');
    expect(rawDiskText).not.toContain(appPassword);
    expect(rawDiskText).not.toMatch(/password|passwd|pwd|secret|token/i);

    const parsedDisk = JSON.parse(rawDiskText) as Record<string, unknown>;
    expect(parsedDisk).toEqual({
      backend: 'postgres',
      postgresUrl: stripPostgresUrlCredentials(pgEnv.appUrl),
      registryDatabase: regDb,
    });
    expect(parsedDisk).not.toHaveProperty('project');
    expect(parsedDisk).not.toHaveProperty('instance');
    expect(parsedDisk).not.toHaveProperty('endpoint');

    // 3. Verify all 7 catalog tables physically exist in live PostgreSQL:
    const checkPool = createScopedPgPool(pgEnv.appUrl, { max: 1 });
    try {
      const tblRes = await checkPool.query<{ table_name: string }>(
        `SELECT table_name
         FROM information_schema.tables
         WHERE table_schema = $1
         ORDER BY table_name ASC`,
        [regSchema]
      );
      expect(tblRes.rows.map((r) => r.table_name)).toEqual([
        'index_jobs',
        'job_events',
        'job_planned_files',
        'registry_files',
        'repos',
        'symbol_defs',
        'symbol_refs',
      ]);
    } finally {
      await checkPool.end();
    }

    // 4. Re-run `spannercg setup --backend postgres` with NO `--postgres-url` and NO
    // `SPANNERCG_POSTGRES_URL`, authenticating strictly from non-secret `config.json` + `PGPASSWORD`:
    const second = execCli(['setup', '--backend', 'postgres'], xdgHome, {
      env: { PGPASSWORD: appPassword },
    });
    expect(second.status).toBe(0);
    expect(second.combined).toContain('0 repositories');
    expect(second.combined).not.toContain(appPassword);

    // 5. Discrete libpq `PGHOST`/`PGPORT`/`PGDATABASE`/`PGUSER`/`PGPASSWORD` setup on a fresh XDG dir:
    const xdgDiscrete = fs.mkdtempSync(path.join(tmpRoot, 'xdg-discrete-'));
    const parsedApp = new URL(pgEnv.appUrl);
    const discreteRun = execCli(
      ['setup', '--backend', 'postgres', '--registry-db', regDb],
      xdgDiscrete,
      {
        env: {
          PGHOST: pgEnv.host,
          PGPORT: String(pgEnv.port),
          PGDATABASE: pgEnv.database,
          PGUSER: decodeURIComponent(parsedApp.username),
          PGPASSWORD: appPassword,
        },
      }
    );
    expect(discreteRun.status).toBe(0);
    const discreteCfg = fs.readFileSync(
      globalConfigPath({ XDG_CONFIG_HOME: xdgDiscrete, APPDATA: xdgDiscrete }),
      'utf8'
    );
    expect(discreteCfg).not.toContain(appPassword);
    expect(readGlobalConfig({ XDG_CONFIG_HOME: xdgDiscrete, APPDATA: xdgDiscrete })).toEqual({
      backend: 'postgres',
      postgresUrl: stripPostgresUrlCredentials(pgEnv.appUrl),
      registryDatabase: regDb,
    });

    // 6. Omni -> Postgres live CLI switch logs non-interactive switch notice and clears `endpoint` on disk:
    const xdgOmniSwitch = fs.mkdtempSync(path.join(tmpRoot, 'xdg-omni-switch-'));
    const omniEnvObj = { XDG_CONFIG_HOME: xdgOmniSwitch, APPDATA: xdgOmniSwitch };
    writeConnectionProfile(
      { backend: 'omni', endpoint: 'localhost:15000', project: 'default', instance: 'default' },
      { registryDatabase: 'old-omni-reg' },
      omniEnvObj
    );
    const omniToPg = execCli(
      ['setup', '--backend', 'postgres', '--postgres-url', pgEnv.appUrl, '--registry-db', regDb],
      xdgOmniSwitch
    );
    expect(omniToPg.status).toBe(0);
    expect(omniToPg.combined).toContain(
      'Switching machine configuration from local Spanner Omni (omni @ localhost:15000) to PostgreSQL.'
    );
    expect(omniToPg.combined).not.toContain(appPassword);
    const omniSwitchedRaw = fs.readFileSync(globalConfigPath(omniEnvObj), 'utf8');
    expect(omniSwitchedRaw).not.toContain(appPassword);
    const omniSwitchedJson = JSON.parse(omniSwitchedRaw) as Record<string, unknown>;
    expect(omniSwitchedJson).toEqual({
      backend: 'postgres',
      postgresUrl: stripPostgresUrlCredentials(pgEnv.appUrl),
      registryDatabase: regDb,
    });
    expect(omniSwitchedJson).not.toHaveProperty('endpoint');
    expect(omniSwitchedJson).not.toHaveProperty('project');
    expect(omniSwitchedJson).not.toHaveProperty('instance');
  }, 120_000);

  it('rejects unreachable hosts, bad passwords, missing databases, insufficient writer privileges, and conflicting flags without writing config.json or leaking secrets', async () => {
    // 1. Unreachable closed loopback port:
    const closedPort = await getClosedLoopbackPort();
    const xdgUnreach = fs.mkdtempSync(path.join(tmpRoot, 'xdg-unreach-'));
    const unreachSecret = 'UnreachSecretPw_98123';
    const unreachRes = execCli(
      [
        'setup',
        '--backend',
        'postgres',
        '--postgres-url',
        `postgresql://cg_user:${unreachSecret}@127.0.0.1:${closedPort}/spannercg`,
      ],
      xdgUnreach
    );
    expect(unreachRes.status).not.toBe(0);
    expect(unreachRes.combined).toMatch(/Could not reach PostgreSQL/i);
    expect(unreachRes.combined).not.toContain(unreachSecret);
    expect(fs.existsSync(globalConfigPath({ XDG_CONFIG_HOME: xdgUnreach, APPDATA: xdgUnreach }))).toBe(
      false
    );

    // 2. Bad credentials (`28P01`) against live PostgreSQL:
    const xdgBadAuth = fs.mkdtempSync(path.join(tmpRoot, 'xdg-badauth-'));
    const wrongPw = 'WrongPassword_776655_NeverLeak';
    const badAuthUrl = new URL(pgEnv.appUrl);
    badAuthUrl.password = wrongPw;
    const badAuthRes = execCli(
      ['setup', '--backend', 'postgres', '--postgres-url', badAuthUrl.toString()],
      xdgBadAuth
    );
    expect(badAuthRes.status).not.toBe(0);
    expect(badAuthRes.combined).toMatch(/PostgreSQL authentication failed|Could not reach PostgreSQL/i);
    expect(badAuthRes.combined).not.toContain(wrongPw);
    expect(fs.existsSync(globalConfigPath({ XDG_CONFIG_HOME: xdgBadAuth, APPDATA: xdgBadAuth }))).toBe(
      false
    );

    // 3. Non-existent database (`3D000`) against live PostgreSQL:
    const xdgMissingDb = fs.mkdtempSync(path.join(tmpRoot, 'xdg-missingdb-'));
    const appPassword = extractPasswordFromUrl(pgEnv.appUrl);
    const missingDbUrl = new URL(pgEnv.appUrl);
    missingDbUrl.pathname = `/cg_missing_db_${process.pid}`;
    const missingDbRes = execCli(
      ['setup', '--backend', 'postgres', '--postgres-url', missingDbUrl.toString()],
      xdgMissingDb
    );
    expect(missingDbRes.status).not.toBe(0);
    // Direct PG returns 3D000 (`CREATE DATABASE`); PgBouncer returns 08P01/28P01 (`no such database`)
    expect(missingDbRes.combined).toMatch(
      /CREATE DATABASE|does not exist|no such database|authentication failed/i
    );
    expect(missingDbRes.combined).not.toContain(appPassword);
    expect(
      fs.existsSync(globalConfigPath({ XDG_CONFIG_HOME: xdgMissingDb, APPDATA: xdgMissingDb }))
    ).toBe(false);

    // 4. Insufficient writer privilege (`REQ-AWS-01`):
    if (pgEnv.canManageRoles) {
      const xdgReader = fs.mkdtempSync(path.join(tmpRoot, 'xdg-reader-'));
      const readerPass = extractPasswordFromUrl(pgEnv.readerUrl);
      const unprivRegDb = `reg-unpriv-${runTag}`;
      const unprivRes = execCli(
        [
          'setup',
          '--backend',
          'postgres',
          '--postgres-url',
          pgEnv.readerUrl,
          '--registry-db',
          unprivRegDb,
        ],
        xdgReader
      );
      expect(unprivRes.status).not.toBe(0);
      expect(unprivRes.combined).toContain('Insufficient PostgreSQL privileges');
      expect(unprivRes.combined).toContain('GRANT CONNECT, CREATE, TEMPORARY ON DATABASE');
      expect(unprivRes.combined).toContain('spannercg connect --backend postgres');
      if (readerPass) {
        expect(unprivRes.combined).not.toContain(readerPass);
      }
      expect(fs.existsSync(globalConfigPath({ XDG_CONFIG_HOME: xdgReader, APPDATA: xdgReader }))).toBe(
        false
      );
    } else {
      // Single-role PgBouncer pooler CI mode (`cg_app` is NOSUPERUSER): trigger a genuine
      // live PostgreSQL `42501` against `pg_catalog.pg_authid` and verify redaction + classification!
      const pool = createScopedPgPool(pgEnv.appUrl, { max: 1 });
      try {
        let caught: unknown;
        try {
          await pool.query('SELECT rolpassword FROM pg_catalog.pg_authid LIMIT 1');
        } catch (e) {
          caught = e;
        }
        expect(caught).toBeDefined();
        const classified = classifySpannerError(caught, {
          backend: 'postgres',
          instance: 'postgres',
          postgresUrl: pgEnv.appUrl,
        } as never);
        expect(classified).toContain('Insufficient PostgreSQL privileges');
        expect(classified).not.toContain(appPassword);
        expect(authErrorHint(caught)).toContain('Insufficient PostgreSQL privileges');
      } finally {
        await pool.end();
      }
    }

    // 5. Conflicting CLI flags fail non-zero without writing config.json:
    const xdgConflict = fs.mkdtempSync(path.join(tmpRoot, 'xdg-conflict-'));
    const conflict1 = execCli(
      ['setup', '--backend', 'postgres', '--project', 'my-gcp-project'],
      xdgConflict
    );
    expect(conflict1.status).not.toBe(0);
    expect(conflict1.combined).toMatch(/Cannot combine PostgreSQL setup/);

    const conflict2 = execCli(
      ['setup', '--backend', 'postgres', '--endpoint', 'localhost:15000'],
      xdgConflict
    );
    expect(conflict2.status).not.toBe(0);
    expect(conflict2.combined).toMatch(/Cannot combine PostgreSQL setup.*--endpoint/);
    expect(
      fs.existsSync(globalConfigPath({ XDG_CONFIG_HOME: xdgConflict, APPDATA: xdgConflict }))
    ).toBe(false);

    // 6. `spannercg setup --backend cloud` on a Postgres-configured machine routes to Cloud Spanner
    // (invoking Cloud credential preflight, never hijacked by Postgres `config.json` or `SPANNERCG_POSTGRES_URL`):
    const xdgCloudRoute = fs.mkdtempSync(path.join(tmpRoot, 'xdg-cloud-route-'));
    const cloudRouteEnvObj = { XDG_CONFIG_HOME: xdgCloudRoute, APPDATA: xdgCloudRoute };
    writeConnectionProfile(
      {
        backend: 'postgres',
        postgresUrl: stripPostgresUrlCredentials(pgEnv.appUrl),
        project: 'postgres',
        instance: 'postgres',
      },
      { registryDatabase: 'codegraph-registry' },
      cloudRouteEnvObj
    );
    const cloudRouteMarker = path.join(tmpRoot, 'cloud-route-gcloud.log');
    const cloudRouteBin = createPoisonGcloudBin(
      path.join(tmpRoot, 'cloud-route-bin'),
      cloudRouteMarker
    );
    const cloudRouteRes = execCli(
      ['setup', '--backend', 'cloud', '--project', 'gcp-proj', '--instance', 'gcp-inst'],
      xdgCloudRoute,
      {
        env: {
          PATH: `${cloudRouteBin}${path.delimiter}${process.env.PATH ?? ''}`,
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
        },
      }
    );
    expect(cloudRouteRes.status).not.toBe(0);
    expect(fs.existsSync(cloudRouteMarker)).toBe(true);
    expect(cloudRouteRes.combined).toContain('gcloud auth login');
    expect(cloudRouteRes.combined).not.toContain(appPassword);
  }, 120_000);

  it('indexes a repo using only setup-persisted config.json + PGPASSWORD and serves secret-free portal telemetry (collectPortalData, status --json, status --html)', async () => {
    const xdgHome = fs.mkdtempSync(path.join(tmpRoot, 'xdg-portal-'));
    const repoDir = fs.mkdtempSync(path.join(tmpRoot, 'repo-portal-'));
    const regDb = `reg-portal-${runTag}`;
    const repoId = `acme/portal-svc-${runTag}`;
    const graphDb = `cg-acme-portal-svc-${runTag}`.slice(0, 30).replace(/-+$/, '');
    createdRegDbs.push(regDb);
    createdGraphDbs.push(graphDb);

    const appPassword = extractPasswordFromUrl(pgEnv.appUrl);

    // 1. Live `preflightSpanner` before graph schema exists:
    const preBefore = await preflightSpanner({
      backend: 'postgres',
      instance: 'postgres',
      database: graphDb,
      postgresUrl: pgEnv.appUrl,
    } as never);
    expect(preBefore).toEqual({
      checked: true,
      ok: true,
      instanceExists: true,
      databaseExists: false,
      hasGraph: false,
    });

    // 2. Setup machine config via real CLI:
    const setupRes = execCli(
      ['setup', '--backend', 'postgres', '--postgres-url', pgEnv.appUrl, '--registry-db', regDb],
      xdgHome
    );
    expect(setupRes.status).toBe(0);

    // 3. Create git repository committing ONLY `{ repoId }` and index using ONLY `config.json` + `PGPASSWORD`!
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'spannercg.json'),
      JSON.stringify({ repoId }, null, 2) + '\n'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'telemetry.ts'),
      [
        'export function recordLatencyMs(route: string, ms: number): string {',
        '  return formatMetric(route, Math.max(0, ms));',
        '}',
        'export function formatMetric(name: string, value: number): string {',
        '  return `${name}=${value}ms`;',
        '}',
        '',
      ].join('\n')
    );
    execFileSync('git', ['init', '-q'], { cwd: repoDir, stdio: 'pipe' });
    execFileSync('git', ['add', '-A'], { cwd: repoDir, stdio: 'pipe' });
    execFileSync(
      'git',
      ['-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'initial telemetry'],
      { cwd: repoDir, stdio: 'pipe' }
    );

    const indexRes = execCli(['index', '--no-local-state', '--store-source', repoDir], xdgHome, {
      cwd: repoDir,
      env: { PGPASSWORD: appPassword },
    });
    expect(indexRes.status).toBe(0);
    expect(indexRes.combined).not.toContain(appPassword);

    // 4. Live `preflightSpanner` after graph schema is indexed:
    const preAfter = await preflightSpanner({
      backend: 'postgres',
      instance: 'postgres',
      database: graphDb,
      postgresUrl: pgEnv.appUrl,
    } as never);
    expect(preAfter).toEqual({
      checked: true,
      ok: true,
      instanceExists: true,
      databaseExists: true,
      hasGraph: true,
    });

    // 5. Direct `collectPortalData` + `renderInstanceStatus` + `renderPortal` verification (zero edits to src/portal/*):
    const savedPgPw = process.env.PGPASSWORD;
    process.env.PGPASSWORD = appPassword;
    try {
      __clearAttachCachesForTests();
      const coords = resolveRegistryCoords({
        XDG_CONFIG_HOME: xdgHome,
        APPDATA: xdgHome,
        PGPASSWORD: appPassword,
      });
      expect(coords).not.toBeNull();
      expect(coords?.backend).toBe('postgres');
      expect(coords?.postgresUrl).not.toContain(appPassword);

      const portalData = await collectPortalData({
        registry: coords!,
        project: coords!.gcpProjectId ?? null,
        nowMs: Date.now(),
      });
      expect(portalData.instance.repoCount).toBe(1);
      expect(portalData.repos).toHaveLength(1);
      expect(portalData.repos[0]!.identity.repoId).toBe(repoId);
      expect(portalData.repos[0]!.status).toBe('healthy');
      expect(portalData.repos[0]!.scale.nodes).toBeGreaterThan(0);
      expect(portalData.repos[0]!.scale.edges).toBeGreaterThan(0);
      expect(portalData.repos[0]!.scale.files).toBe(1);
      expect(portalData.repos[0]!.freshness.schemaVersion).toBe(1);

      const portalJsonStr = JSON.stringify(portalData);
      const portalTextStr = renderInstanceStatus(portalData);
      const portalHtmlStr = renderPortal(portalData);
      expect(portalTextStr).toContain(repoId);
      expect(portalHtmlStr).toContain(repoId);
      expect(portalJsonStr).not.toContain(appPassword);
      expect(portalTextStr).not.toContain(appPassword);
      expect(portalHtmlStr).not.toContain(appPassword);
    } finally {
      if (savedPgPw === undefined) delete process.env.PGPASSWORD;
      else process.env.PGPASSWORD = savedPgPw;
      __clearAttachCachesForTests();
    }

    // 6. Real CLI `spannercg status --json` and `spannercg status --html <file>`:
    const statusJsonRes = execCli(['status', '--json'], xdgHome, {
      env: { PGPASSWORD: appPassword },
    });
    expect(statusJsonRes.status).toBe(0);
    expect(statusJsonRes.stdout).not.toContain(appPassword);
    const parsedStatus = JSON.parse(statusJsonRes.stdout) as {
      repos: Array<{ repoId: string; status: string; nodes: number; edges: number }>;
    };
    expect(parsedStatus.repos).toHaveLength(1);
    expect(parsedStatus.repos[0]!.repoId).toBe(repoId);
    expect(parsedStatus.repos[0]!.status).toBe('healthy');
    expect(parsedStatus.repos[0]!.nodes).toBeGreaterThan(0);

    const htmlOut = path.join(tmpRoot, 'portal-snapshot.html');
    const statusHtmlRes = execCli(['status', '--html', htmlOut], xdgHome, {
      env: { PGPASSWORD: appPassword },
    });
    expect(statusHtmlRes.status).toBe(0);
    const diskHtml = fs.readFileSync(htmlOut, 'utf8');
    expect(diskHtml).toContain(repoId);
    expect(diskHtml).not.toContain(appPassword);

    // 7. Zero poison `gcloud` invocations and zero non-loopback egress violations!
    expect(fs.existsSync(gcloudMarker)).toBe(false);
    expect(fs.existsSync(egressLog)).toBe(false);
  }, 180_000);
});

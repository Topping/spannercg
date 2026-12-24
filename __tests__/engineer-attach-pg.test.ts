/**
 * PostgreSQL Parity Port of `__tests__/engineer-attach-omni.test.ts`
 * (`__tests__/engineer-attach-pg.test.ts`).
 *
 * End-to-end Engineer Attach (CUJ J3) over live PostgreSQL 18+ enforcing strict
 * AWS RDS least-privilege role separation (`REQ-AWS-01`, `REQ-SEC-02..03`):
 *   - Platform/CI writer (`pgEnv.appUrl`: `CONNECT, CREATE` on DB, non-superuser)
 *     onboards two sibling repos (`--store-source`) committing ONLY `{ repoId }`
 *     and grants `USAGE` + `SELECT` on their schemas + the shared catalog schema
 *     to the read-only engineer role (`pgEnv.readerUrl`: `CONNECT` + `USAGE` +
 *     `SELECT` ONLY — zero `CREATE ON DATABASE`, zero schema `CREATE`, zero DML).
 *   - Attached engineer runs `spannercg connect --backend postgres` with
 *     `pgEnv.readerUrl` (under `egress-guard.cjs`, poisoned ADC, and a poison
 *     `gcloud` binary in `PATH`), persisting non-secret coordinates to `config.json`
 *     and authenticating subsequent reads via `PGPASSWORD`.
 *   - Verifies `connect`, `repos`, `status`, `CodeGraph.openForQueries`, CLI
 *     `explore` / `query` / `callers` / `node`, MCP `spannercg_explore`, and
 *     cross-repo MCP resolution all succeed under `readerUrl`, while write
 *     attempts (`index`, `sync`, `drop-repo`) under `readerUrl` fail cleanly with
 *     redacted permission-denied guidance and leave remote state untouched.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import CodeGraph from '../src/index';
import { __clearAttachCachesForTests } from '../src/db/attach-resolver';
import { SpannerStore } from '../src/db/spanner-store';
import { RepoRouter } from '../src/mcp/repo-router';
import { ToolHandler, __setLoadCodeGraphForTests } from '../src/mcp/tools';
import { RegistryStore } from '../src/registry/registry-store';
import { stripPostgresUrlCredentials, toPgRegistrySchema } from '../src/backends/postgres/pg-ident';
import { asPostgresBackendError } from '../src/backends/postgres/postgres-graph-store';
import { globalConfigPath } from '../src/setup/global-config';
import {
  createScopedPgPool,
  describePg,
  quoteTestSchema,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const CLI = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function extractPasswordFromUrl(rawUrl: string): string {
  const u = new URL(rawUrl);
  return u.password ? decodeURIComponent(u.password) : '';
}

function createPoisonGcloudBin(dir: string, markerFile: string): string {
  fs.mkdirSync(dir, { recursive: true });
  if (process.platform === 'win32') {
    fs.writeFileSync(
      path.join(dir, 'gcloud.cmd'),
      `@echo invoked > "${markerFile}"\r\n@exit /b 99\r\n`
    );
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

const uniq = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
const REG_DB = `reg-j3-${uniq}`;
const GRAPH_DB = `cg-j3-demo-${uniq}`;
const SIBLING_GRAPH_DB = `cg-j3-shrd-${uniq}`;
const RESTRICTED_GRAPH_DB = `cg-j3-priv-${uniq}`;
const REPO_ID = `acme/j3-demo-${uniq}`;
const SIBLING_REPO_ID = `acme/j3-shared-${uniq}`;

const ENV_KEYS = [
  'SPANNERCG_BACKEND',
  'SPANNERCG_POSTGRES_URL',
  'SPANNERCG_POSTGRES_PASSWORD_CMD',
  'SPANNERCG_SPANNER_BACKEND',
  'SPANNERCG_SPANNER_PROJECT',
  'SPANNERCG_SPANNER_INSTANCE',
  'SPANNERCG_SPANNER_DATABASE',
  'SPANNERCG_SPANNER_ENDPOINT',
  'SPANNERCG_REGISTRY_PROJECT',
  'SPANNERCG_REGISTRY_INSTANCE',
  'SPANNERCG_REGISTRY_DATABASE',
  'SPANNERCG_REGISTRY_ENDPOINT',
  'SPANNERCG_REGISTRY_REPO_ID',
  'PGHOST',
  'PGPORT',
  'PGDATABASE',
  'PGUSER',
  'PGPASSWORD',
  'PGSSLMODE',
  'XDG_CONFIG_HOME',
  'APPDATA',
] as const;

describePg('engineer-attach E2E over live PostgreSQL (least-privilege readerUrl)', () => {
  let pgEnv!: PgTestEnvironment;
  let tmpRoot = '';
  let writerDir = '';
  let siblingWriterDir = '';
  let readerDir = '';
  let emptyDir = '';
  let configHome = '';
  let poisonBinDir = '';
  let gcloudMarker = '';
  let egressLog = '';
  let appPassword = '';
  let readerPassword = '';
  let connectCombinedOut = '';
  let preGrantConnectRes: { status: number; combined: string; cfgExists: boolean } | null = null;
  let usageOnlyConnectRes: { status: number; combined: string; cfgExists: boolean } | null = null;
  const saved: Record<string, string | undefined> = {};
  const graphs: CodeGraph[] = [];

  function baseSubprocessEnv(overrides?: Record<string, string | undefined>): NodeJS.ProcessEnv {
    const clean: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) {
      if ((ENV_KEYS as readonly string[]).includes(k)) continue;
      clean[k] = v;
    }
    const existingNodeOpts = clean.NODE_OPTIONS ? `${clean.NODE_OPTIONS} ` : '';
    const merged: NodeJS.ProcessEnv = {
      ...clean,
      PATH: `${poisonBinDir}${path.delimiter}${clean.PATH ?? ''}`,
      XDG_CONFIG_HOME: configHome,
      APPDATA: configHome,
      GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-j3-pg-no-adc.json',
      SPANNERCG_TELEMETRY: '0',
      SPANNERCG_NO_UPDATE_CHECK: '1',
      SPANNERCG_NO_WATCH: '1',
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
    opts?: { cwd?: string; env?: Record<string, string | undefined> }
  ): { status: number; stdout: string; stderr: string; combined: string } {
    try {
      const stdout = execFileSync(process.execPath, [CLI, ...args], {
        cwd: opts?.cwd ?? emptyDir,
        encoding: 'utf8',
        env: baseSubprocessEnv(opts?.env),
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 120_000,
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

  beforeAll(async () => {
    pgEnv = await requirePg();
    appPassword = extractPasswordFromUrl(pgEnv.appUrl);
    readerPassword = extractPasswordFromUrl(pgEnv.readerUrl);

    for (const k of ENV_KEYS) {
      saved[k] = process.env[k];
      delete process.env[k];
    }

    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-j3-pg-'));
    configHome = path.join(tmpRoot, 'xdg-engineer');
    emptyDir = path.join(tmpRoot, 'empty-cwd');
    fs.mkdirSync(configHome, { recursive: true });
    fs.mkdirSync(emptyDir, { recursive: true });

    gcloudMarker = path.join(tmpRoot, 'poison-gcloud-invoked.log');
    poisonBinDir = createPoisonGcloudBin(path.join(tmpRoot, 'poison-bin'), gcloudMarker);
    egressLog = path.join(tmpRoot, 'egress-violations.jsonl');

    // ── 1. Platform/CI Writer (`pgEnv.appUrl`): onboard primary + sibling repos ──
    const writerXdg = path.join(tmpRoot, 'xdg-writer');
    fs.mkdirSync(writerXdg, { recursive: true });

    const reg = await RegistryStore.create({
      backend: 'postgres',
      instance: 'postgres',
      database: REG_DB,
      postgresUrl: pgEnv.appUrl,
    });
    await reg.close();

    // Also create a restricted schema that `readerUser` is NOT granted access to:
    const privStore = await SpannerStore.create({
      backend: 'postgres',
      instance: 'postgres',
      database: RESTRICTED_GRAPH_DB,
      postgresUrl: pgEnv.appUrl,
    });
    await privStore.setMetadata('schema_version', '1');
    await privStore.close();

    const seedGitRepo = (dir: string, repoId: string, files: Record<string, string>) => {
      fs.mkdirSync(dir, { recursive: true });
      for (const [rel, content] of Object.entries(files)) {
        const full = path.join(dir, rel);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content);
      }
      fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId }));
      execFileSync('git', ['init', '-q'], { cwd: dir, stdio: 'pipe' });
      execFileSync('git', ['add', '-A'], { cwd: dir, stdio: 'pipe' });
      execFileSync(
        'git',
        ['-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'fixture'],
        { cwd: dir, stdio: 'pipe' }
      );
    };

    writerDir = path.join(tmpRoot, 'writer-demo');
    seedGitRepo(writerDir, REPO_ID, {
      'greet.ts': [
        'export function greetEngineer(name: string): string {',
        '  return `hello ${name}`;',
        '}',
        'export function farewellEngineer(name: string): string {',
        '  return greetEngineer(name) + " bye";',
        '}',
        '',
      ].join('\n'),
    });

    siblingWriterDir = path.join(tmpRoot, 'writer-sibling');
    seedGitRepo(siblingWriterDir, SIBLING_REPO_ID, {
      'badge.ts': [
        'export function formatEngineerBadge(handle: string): string {',
        '  return `[staff:${handle.toLowerCase()}]`;',
        '}',
        '',
      ].join('\n'),
    });

    for (const [dir, repoId, gdb] of [
      [writerDir, REPO_ID, GRAPH_DB],
      [siblingWriterDir, SIBLING_REPO_ID, SIBLING_GRAPH_DB],
    ] as const) {
      const idx = execCli(['index', dir, '--force', '--no-local-state', '--store-source'], {
        cwd: dir,
        env: {
          XDG_CONFIG_HOME: writerXdg,
          APPDATA: writerXdg,
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
          SPANNERCG_SPANNER_DATABASE: gdb,
          SPANNERCG_REGISTRY_DATABASE: REG_DB,
          SPANNERCG_REGISTRY_REPO_ID: repoId,
        },
      });
      if (idx.status !== 0) {
        throw new Error(`Writer index failed for ${repoId}:\n${idx.combined}`);
      }
    }

    // ── 2a. BEFORE granting reader schema access, verify `spannercg connect` under `readerUrl` fails cleanly without writing config.json ──
    const regSchema = toPgRegistrySchema(REG_DB);
    if (pgEnv.canManageRoles) {
      const preGrantXdg = path.join(tmpRoot, 'xdg-pre-grant');
      fs.mkdirSync(preGrantXdg, { recursive: true });
      const deniedConnect = execCli(
        [
          'connect',
          '--backend',
          'postgres',
          '--postgres-url',
          pgEnv.readerUrl,
          '--registry-db',
          REG_DB,
        ],
        {
          env: {
            XDG_CONFIG_HOME: preGrantXdg,
            APPDATA: preGrantXdg,
          },
        }
      );
      preGrantConnectRes = {
        status: deniedConnect.status,
        combined: deniedConnect.combined,
        cfgExists: fs.existsSync(
          globalConfigPath({ XDG_CONFIG_HOME: preGrantXdg, APPDATA: preGrantXdg })
        ),
      };

      // 2a-ii. Grant schema `USAGE` ONLY (without table `SELECT`) so preflight passes and
      // `probePostgresRegistry` (`listRepos`) hits live `42501` -> `postgresProbeRemedy`:
      const adminPool = createScopedPgPool(pgEnv.adminUrl, { max: 1 });
      try {
        await adminPool.query(
          `GRANT USAGE ON SCHEMA ${quoteTestSchema(regSchema)} TO "${pgEnv.readerUser}"`
        );
      } finally {
        await adminPool.end();
      }

      const usageOnlyXdg = path.join(tmpRoot, 'xdg-usage-only');
      fs.mkdirSync(usageOnlyXdg, { recursive: true });
      const usageOnlyConnect = execCli(
        [
          'connect',
          '--backend',
          'postgres',
          '--postgres-url',
          pgEnv.readerUrl,
          '--registry-db',
          REG_DB,
        ],
        {
          env: {
            XDG_CONFIG_HOME: usageOnlyXdg,
            APPDATA: usageOnlyXdg,
          },
        }
      );
      usageOnlyConnectRes = {
        status: usageOnlyConnect.status,
        combined: usageOnlyConnect.combined,
        cfgExists: fs.existsSync(
          globalConfigPath({ XDG_CONFIG_HOME: usageOnlyXdg, APPDATA: usageOnlyXdg })
        ),
      };
    }

    // ── 2b. Platform Admin grants `USAGE` + `SELECT` ONLY on catalog + 2 repo schemas to `readerUser` ──
    await pgEnv.grantReaderSchemaAccess(regSchema);
    await pgEnv.grantReaderSchemaAccess(GRAPH_DB);
    await pgEnv.grantReaderSchemaAccess(SIBLING_GRAPH_DB);

    // ── 3. Attached Engineer runs real CLI `spannercg connect` using ONLY `pgEnv.readerUrl` ──
    const connectRes = execCli([
      'connect',
      '--backend',
      'postgres',
      '--postgres-url',
      pgEnv.readerUrl,
      '--registry-db',
      REG_DB,
    ]);
    if (connectRes.status !== 0) {
      throw new Error(`Engineer connect failed:\n${connectRes.combined}`);
    }
    connectCombinedOut = connectRes.combined;

    // ── 4. Engineer workspace has ONLY `{ repoId }` — no `.spannercg/`, no source files, no coordinates ──
    readerDir = path.join(tmpRoot, 'reader-bare');
    fs.mkdirSync(readerDir, { recursive: true });
    fs.writeFileSync(path.join(readerDir, 'spannercg.json'), JSON.stringify({ repoId: REPO_ID }));

    // Activate engineer's hermetic machine config + `PGPASSWORD` for in-process reader calls:
    process.env.XDG_CONFIG_HOME = configHome;
    process.env.APPDATA = configHome;
    process.env.PGPASSWORD = readerPassword;
    __clearAttachCachesForTests();
  }, 180_000);

  afterAll(async () => {
    for (const cg of graphs) {
      try {
        await cg.close();
      } catch {
        /* best-effort teardown */
      }
    }
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    __clearAttachCachesForTests();
    if (pgEnv) {
      for (const gdb of [GRAPH_DB, SIBLING_GRAPH_DB, RESTRICTED_GRAPH_DB]) {
        const gSt = SpannerStore.open({
          backend: 'postgres',
          instance: 'postgres',
          database: gdb,
          postgresUrl: pgEnv.appUrl,
        });
        await gSt.dropDatabase().catch(() => undefined);
        await gSt.close().catch(() => undefined);
      }
      const regSt = RegistryStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: REG_DB,
        postgresUrl: pgEnv.appUrl,
      });
      await regSt.dropDatabase().catch(() => undefined);
      await regSt.close().catch(() => undefined);
    }
    if (tmpRoot) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }, 90_000);

  it('writer commits only { repoId } and engineer connect writes strictly non-secret config.json (REQ-SEC-02)', () => {
    const committed = JSON.parse(
      fs.readFileSync(path.join(writerDir, 'spannercg.json'), 'utf8')
    ) as Record<string, unknown>;
    expect(committed).toEqual({ repoId: REPO_ID });

    expect(connectCombinedOut).toContain('2 repositories are served');
    if (readerPassword) {
      expect(connectCombinedOut).not.toContain(readerPassword);
    }
    if (appPassword) {
      expect(connectCombinedOut).not.toContain(appPassword);
    }

    const cfgPath = globalConfigPath({ XDG_CONFIG_HOME: configHome, APPDATA: configHome });
    const rawCfg = fs.readFileSync(cfgPath, 'utf8');
    if (readerPassword) {
      expect(rawCfg).not.toContain(readerPassword);
    }
    expect(JSON.parse(rawCfg)).toEqual({
      backend: 'postgres',
      postgresUrl: stripPostgresUrlCredentials(pgEnv.readerUrl),
      registryDatabase: REG_DB,
    });

    // `connect` against an unbootstrapped `--registry-db` under `readerUrl` fails cleanly without DDL:
    const missingXdg = fs.mkdtempSync(path.join(tmpRoot, 'xdg-missing-reg-'));
    const missingConnect = execCli(
      [
        'connect',
        '--backend',
        'postgres',
        '--postgres-url',
        pgEnv.readerUrl,
        '--registry-db',
        `reg-never-created-${uniq}`,
      ],
      {
        env: {
          XDG_CONFIG_HOME: missingXdg,
          APPDATA: missingXdg,
        },
      }
    );
    expect(missingConnect.status).not.toBe(0);
    expect(missingConnect.combined).toMatch(/does not exist/i);
    if (readerPassword) {
      expect(missingConnect.combined).not.toContain(readerPassword);
    }
    expect(
      fs.existsSync(globalConfigPath({ XDG_CONFIG_HOME: missingXdg, APPDATA: missingXdg }))
    ).toBe(false);

    // Before `grantReaderSchemaAccess(regSchema)`, `connect` under `readerUrl` fails non-zero with
    // GRANT USAGE + GRANT SELECT remediation and writes NO `config.json`:
    if (pgEnv.canManageRoles) {
      expect(preGrantConnectRes).not.toBeNull();
      expect(preGrantConnectRes!.status).not.toBe(0);
      expect(preGrantConnectRes!.combined).toContain('GRANT USAGE ON SCHEMA');
      expect(preGrantConnectRes!.combined).toContain('GRANT SELECT ON ALL TABLES IN SCHEMA');
      if (readerPassword) {
        expect(preGrantConnectRes!.combined).not.toContain(readerPassword);
      }
      expect(preGrantConnectRes!.cfgExists).toBe(false);

      // With schema `USAGE` granted but table `SELECT` omitted, `probePostgresRegistry` hits live
      // `42501` on `repos`, surfaces `postgresProbeRemedy` (`GRANT SELECT ON ALL TABLES`), and writes NO `config.json`:
      expect(usageOnlyConnectRes).not.toBeNull();
      expect(usageOnlyConnectRes!.status).not.toBe(0);
      expect(usageOnlyConnectRes!.combined).toContain('cannot read catalog schema');
      expect(usageOnlyConnectRes!.combined).toContain('GRANT SELECT ON ALL TABLES IN SCHEMA');
      if (readerPassword) {
        expect(usageOnlyConnectRes!.combined).not.toContain(readerPassword);
      }
      expect(usageOnlyConnectRes!.cfgExists).toBe(false);
    }
  });

  it('spannercg repos & status succeed under least-privilege readerUrl via non-secret config.json + PGPASSWORD', () => {
    const reposJson = execCli(['repos', '--json'], {
      env: { PGPASSWORD: readerPassword },
    });
    expect(reposJson.status).toBe(0);
    const parsed = JSON.parse(reposJson.stdout) as Array<{
      repoId: string;
      graphDatabase: string;
    }>;
    expect(parsed.map((r) => r.repoId).sort()).toEqual([REPO_ID, SIBLING_REPO_ID].sort());

    const reposHuman = execCli(['repos'], {
      env: { PGPASSWORD: readerPassword },
    });
    expect(reposHuman.status).toBe(0);
    expect(reposHuman.stdout).toContain(REPO_ID);
    expect(reposHuman.stdout).toContain(SIBLING_REPO_ID);

    const statusDetail = execCli(['status', '--repo', REPO_ID], {
      env: { PGPASSWORD: readerPassword },
    });
    expect(statusDetail.status).toBe(0);
    expect(statusDetail.stdout).toContain(REPO_ID);
    expect(statusDetail.stdout).toContain(GRAPH_DB);
    if (readerPassword) {
      expect(statusDetail.combined).not.toContain(readerPassword);
    }
  }, 60_000);

  it('a repoId-only reader directory resolves through PostgresRegistryStore and serves API + CLI search/context/explore under readerUrl', async () => {
    const cg = await CodeGraph.openForQueries(readerDir);
    graphs.push(cg);

    const stats = await cg.getStats();
    expect(stats.nodeCount).toBeGreaterThan(0);

    const hits = await cg.searchNodes('greetEngineer');
    const greetHit = hits.find((h) => h.node.name === 'greetEngineer');
    expect(greetHit).toBeDefined();

    const callers = await cg.getCallers(greetHit!.node.id);
    expect(callers.some((c) => c.node.name === 'farewellEngineer')).toBe(true);

    const ctx = await cg.buildContext('greetEngineer farewellEngineer');
    const ctxText = typeof ctx === 'string' ? ctx : JSON.stringify(ctx);
    expect(ctxText).toContain('greetEngineer');
    expect(ctxText).toContain('farewellEngineer');

    // Real CLI `explore` inside `readerDir` (zero `.ts` files on disk!) serves stored source from PostgreSQL:
    const exploreCli = execCli(['explore', 'greetEngineer', 'farewellEngineer', '--no-daemon'], {
      cwd: readerDir,
      env: { PGPASSWORD: readerPassword },
    });
    expect(exploreCli.status).toBe(0);
    expect(exploreCli.stdout).toContain('greetEngineer');
    expect(exploreCli.stdout).toContain('farewellEngineer');
    expect(exploreCli.stdout).toContain('hello ${name}');

    // Real CLI `query --repo` and `callers --repo` from an empty directory:
    const queryCli = execCli(['query', 'greetEngineer', '--repo', REPO_ID, '--json'], {
      cwd: emptyDir,
      env: { PGPASSWORD: readerPassword },
    });
    expect(queryCli.status).toBe(0);
    const queryHits = JSON.parse(queryCli.stdout) as Array<{ node: { name: string } }>;
    expect(queryHits.some((h) => h.node.name === 'greetEngineer')).toBe(true);

    const callersCli = execCli(['callers', 'greetEngineer', '--repo', REPO_ID, '--json'], {
      cwd: emptyDir,
      env: { PGPASSWORD: readerPassword },
    });
    expect(callersCli.status).toBe(0);
    const callersPayload = JSON.parse(callersCli.stdout) as {
      callers: Array<{ name: string }>;
    };
    expect(callersPayload.callers.some((c) => c.name === 'farewellEngineer')).toBe(true);
  }, 90_000);

  it('serves local and cross-repo MCP spannercg_explore & spannercg_list_repos under readerUrl via RepoRouter', async () => {
    const attachedCg = await CodeGraph.openForQueries(readerDir);
    graphs.push(attachedCg);

    const router = new RepoRouter({
      backend: 'postgres',
      gcpProjectId: 'postgres',
      instance: 'postgres',
      database: REG_DB,
      postgresUrl: pgEnv.readerUrl,
    } as never);
    const handler = new ToolHandler(attachedCg);
    handler.setRepoRouter(router);

    try {
      const localExplore = await handler.execute('spannercg_explore', {
        query: 'greetEngineer farewellEngineer',
      });
      expect(localExplore.isError).toBeFalsy();
      const localText = localExplore.content[0]?.text ?? '';
      expect(localText).toContain('farewellEngineer');
      expect(localText).toContain('hello ${name}');

      const crossExplore = await handler.execute('spannercg_explore', {
        query: 'formatEngineerBadge',
        repo: 'j3-shared',
      });
      expect(crossExplore.isError).toBeFalsy();
      const crossText = crossExplore.content[0]?.text ?? '';
      expect(crossText).toContain('formatEngineerBadge');
      expect(crossText).toContain('[staff:${handle.toLowerCase()}]');

      const listRes = await handler.execute('spannercg_list_repos', {});
      expect(listRes.isError).toBeFalsy();
      const listText = listRes.content[0]?.text ?? '';
      expect(listText).toContain(REPO_ID);
      expect(listText).toContain(SIBLING_REPO_ID);
      if (readerPassword) {
        expect(listText).not.toContain(readerPassword);
      }
    } finally {
      router.closeAll();
    }
  }, 60_000);

  it('surfaces NOT_FOUND (5) vs PERMISSION_DENIED (7) on unindexed/restricted schemas and returns success-shaped MCP guidance on unregistered repoId', async () => {
    // 1. Unregistered repoId via CodeGraph.openForQueries:
    const strangerDir = fs.mkdtempSync(path.join(tmpRoot, 'stranger-'));
    fs.writeFileSync(
      path.join(strangerDir, 'spannercg.json'),
      JSON.stringify({ repoId: 'acme/never-indexed' })
    );
    await expect(CodeGraph.openForQueries(strangerDir)).rejects.toThrow(
      /not indexed on the shared instance/
    );

    // 2. Unregistered repoId via MCP tool call is SUCCESS-shaped (never `isError`, upstream doctrine):
    __setLoadCodeGraphForTests(CodeGraph);
    try {
      const handler = new ToolHandler(null);
      const res = await handler.execute('spannercg_search', {
        query: 'x',
        projectPath: strangerDir,
      });
      expect(res.isError).toBeUndefined();
      expect(res.content[0]!.text).toContain('not indexed on the shared instance');
      if (readerPassword) {
        expect(res.content[0]!.text).not.toContain(readerPassword);
      }
    } finally {
      __setLoadCodeGraphForTests(null);
    }

    // 3. Direct PostgresGraphStore.open on missing schema -> gRPC 5 (NOT_FOUND, zero DDL attempted):
    const missingStore = SpannerStore.open({
      backend: 'postgres',
      instance: 'postgres',
      database: `cg-missing-${uniq}`,
      postgresUrl: pgEnv.readerUrl,
    });
    try {
      let missingErr: unknown;
      try {
        await missingStore.getMetadata('schema_version');
      } catch (e) {
        missingErr = e;
      }
      expect((missingErr as { code?: number; grpcCode?: number })?.grpcCode).toBe(5);
    } finally {
      await missingStore.close().catch(() => undefined);
    }

    // 4. Direct PostgresGraphStore.open on existing ungranted schema -> gRPC 7 (PERMISSION_DENIED):
    if (pgEnv.canManageRoles) {
      const restrictedStore = SpannerStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: RESTRICTED_GRAPH_DB,
        postgresUrl: pgEnv.readerUrl,
      });
      try {
        let permErr: unknown;
        try {
          await restrictedStore.getMetadata('schema_version');
        } catch (e) {
          permErr = e;
        }
        expect((permErr as { grpcCode?: number })?.grpcCode).toBe(7);
        const permMsg = String((permErr as Error)?.message);
        expect(permMsg).toMatch(/insufficient PostgreSQL privileges/i);
        expect(permMsg).toContain('GRANT USAGE ON SCHEMA');
        expect(permMsg).toContain('GRANT SELECT ON ALL TABLES IN SCHEMA');
        if (readerPassword) {
          expect(permMsg).not.toContain(readerPassword);
        }
      } finally {
        await restrictedStore.close().catch(() => undefined);
      }
    }
  }, 60_000);

  it('rejects write attempts (index, sync, drop-repo) under least-privilege readerUrl with redacted permission-denied guidance while preserving remote graphs (REQ-AWS-01)', async () => {
    if (pgEnv.canManageRoles) {
      // 1. `spannercg index --no-local-state` on a brand-new repo under `readerUrl` fails cleanly:
      const rogueDir = path.join(tmpRoot, 'rogue-writer');
      fs.mkdirSync(rogueDir, { recursive: true });
      fs.writeFileSync(path.join(rogueDir, 'rogue.ts'), 'export const x = 1;\n');
      fs.writeFileSync(
        path.join(rogueDir, 'spannercg.json'),
        JSON.stringify({ repoId: `acme/rogue-${uniq}` })
      );
      execFileSync('git', ['init', '-q'], { cwd: rogueDir, stdio: 'pipe' });
      execFileSync('git', ['add', '-A'], { cwd: rogueDir, stdio: 'pipe' });
      execFileSync(
        'git',
        ['-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'rogue'],
        { cwd: rogueDir, stdio: 'pipe' }
      );

      const rogueIndex = execCli(['index', rogueDir, '--force', '--no-local-state'], {
        cwd: rogueDir,
        env: { PGPASSWORD: readerPassword },
      });
      expect(rogueIndex.status).not.toBe(0);
      expect(rogueIndex.combined).toMatch(/insufficient PostgreSQL privileges|permission denied/i);
      if (readerPassword) {
        expect(rogueIndex.combined).not.toContain(readerPassword);
      }

      // 2. `spannercg sync --no-local-state` modifying `writerDir` under `readerUrl` fails cleanly:
      const syncClone = path.join(tmpRoot, 'rogue-sync-clone');
      fs.cpSync(writerDir, syncClone, { recursive: true });
      fs.writeFileSync(
        path.join(syncClone, 'greet.ts'),
        'export function greetEngineer(name: string): string {\n  return `tampered ${name}`;\n}\n'
      );

      const rogueSync = execCli(['sync', syncClone, '--no-local-state'], {
        cwd: syncClone,
        env: { PGPASSWORD: readerPassword },
      });
      expect(rogueSync.status).not.toBe(0);
      expect(rogueSync.combined).toMatch(/insufficient PostgreSQL privileges|permission denied/i);
      if (readerPassword) {
        expect(rogueSync.combined).not.toContain(readerPassword);
      }

      // 3. `spannercg drop-repo --yes` under `readerUrl` fails cleanly without dropping data:
      const rogueDrop = execCli(['drop-repo', REPO_ID, readerDir, '--yes'], {
        cwd: readerDir,
        env: { PGPASSWORD: readerPassword },
      });
      expect(rogueDrop.status).not.toBe(0);
      expect(rogueDrop.combined).toMatch(/insufficient PostgreSQL privileges|permission denied|must be owner/i);
      if (readerPassword) {
        expect(rogueDrop.combined).not.toContain(readerPassword);
      }

      // 4. Verify `REPO_ID` and its stored source remain 100% intact after all 3 rejected write attempts!
      const verifyExplore = execCli(['explore', 'greetEngineer', '--no-daemon'], {
        cwd: readerDir,
        env: { PGPASSWORD: readerPassword },
      });
      expect(verifyExplore.status).toBe(0);
      expect(verifyExplore.stdout).toContain('hello ${name}');
      expect(verifyExplore.stdout).not.toContain('tampered');
    } else {
      // Single-role PgBouncer pooler CI mode (`cg_app` is NOSUPERUSER): verify live `42501`
      // from PostgreSQL wraps to gRPC `7` (`PERMISSION_DENIED`) with redacted guidance!
      const pool = createScopedPgPool(pgEnv.readerUrl, { max: 1 });
      try {
        let rawErr: unknown;
        try {
          await pool.query('SELECT rolpassword FROM pg_catalog.pg_authid LIMIT 1');
        } catch (e) {
          rawErr = e;
        }
        const wrapped = asPostgresBackendError(rawErr);
        expect(wrapped.grpcCode).toBe(7);
        expect(wrapped.message).toMatch(/insufficient PostgreSQL privileges/i);
        if (readerPassword) {
          expect(wrapped.message).not.toContain(readerPassword);
        }
      } finally {
        await pool.end();
      }
    }

    // Zero `gcloud` calls and zero non-loopback egress across the entire engineer-attach journey!
    expect(fs.existsSync(gcloudMarker)).toBe(false);
    expect(fs.existsSync(egressLog)).toBe(false);
  }, 120_000);
});

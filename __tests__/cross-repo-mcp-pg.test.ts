/**
 * PostgreSQL Parity Port of `__tests__/cross-repo-mcp-omni.test.ts`
 * (`__tests__/cross-repo-mcp-pg.test.ts`).
 *
 * Verifies cross-repo MCP routing over a LIVE PostgreSQL 18+ server under the
 * non-superuser `pgEnv.appUrl` role with `egress-guard.cjs` enforced:
 *   - Machine-config-only model: each repo commits ONLY `{ repoId }` — database
 *     coordinates never live in `spannercg.json`.
 *   - Two sibling repos indexed into distinct per-repo PostgreSQL schemas
 *     (`cg-*`) and registered in one shared PostgreSQL catalog schema
 *     (`PostgresRegistryStore`).
 *   - `ToolHandler` bound to `RepoRouter` (`backend: 'postgres'`):
 *     * answers `spannercg_explore` with `repo: "library-b"` from `library-b`'s
 *       graph schema + stored `file_contents` bodies (zero local checkout);
 *     * keeps the local (no-`repo`) workbench answering about `service-a`;
 *     * lists both repos via `spannercg_list_repos` backed by `PostgresRegistryStore`;
 *     * self-heals an unknown `repo` with a success-shaped repo list (never `isError`);
 *     * resolves unique short names (`library-b` -> `acme/library-b`).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import CodeGraph from '../src/index';
import { __clearAttachCachesForTests } from '../src/db/attach-resolver';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { RepoRouter } from '../src/mcp/repo-router';
import { ToolHandler } from '../src/mcp/tools';
import { RegistryStore, type RegistryConfig } from '../src/registry/registry-store';
import { describePg, requirePg, type PgTestEnvironment } from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const CLI = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

const RUN = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
const REG_DB = `reg-xrmcp-${RUN}`;
const A = { gdb: `cg-xrmcp-a-${RUN}`, repoId: 'acme/service-a' };
const B = { gdb: `cg-xrmcp-b-${RUN}`, repoId: 'acme/library-b' };
const B_BODY = "  return u + '?retry=1';";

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
  'XDG_CONFIG_HOME',
  'APPDATA',
] as const;

let pgEnv!: PgTestEnvironment;
let dirA = '';
let egressLog = '';

function graphCfg(database: string): SpannerStoreOptions {
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  };
}

function regCfg(database: string): RegistryConfig {
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  } as unknown as RegistryConfig;
}

function childGuardEnv(): NodeJS.ProcessEnv {
  const existingNodeOpts = process.env.NODE_OPTIONS ? `${process.env.NODE_OPTIONS} ` : '';
  return {
    GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-no-adc.json',
    SPANNERCG_TELEMETRY: '0',
    SPANNERCG_NO_UPDATE_CHECK: '1',
    ...(isLoopback(pgEnv.host)
      ? {
          NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
          SPANNERCG_EGRESS_LOG: egressLog,
        }
      : {}),
  };
}

function writerEnv(gdb: string, repoId: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    ...childGuardEnv(),
    SPANNERCG_NO_WATCHDOG: '1',
    SPANNERCG_WASM_RELAUNCHED: '1',
    SPANNERCG_STORE_SOURCE: '1',
    SPANNERCG_SPANNER_BACKEND: 'postgres',
    SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
    SPANNERCG_SPANNER_DATABASE: gdb,
    SPANNERCG_REGISTRY_DATABASE: REG_DB,
    SPANNERCG_REGISTRY_REPO_ID: repoId,
  };
}

function localEnv(): NodeJS.ProcessEnv {
  return {
    ...process.env,
    ...childGuardEnv(),
    SPANNERCG_NO_WATCHDOG: '1',
    SPANNERCG_WASM_RELAUNCHED: '1',
  };
}

function makeRepo(gdb: string, repoId: string, files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-xrmcp-pg-'));
  for (const [f, c] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, f), c);
  }
  fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId }));
  const git = (...a: string[]) => execFileSync('git', a, { cwd: dir, stdio: 'pipe' });
  git('init', '-q');
  git('add', '-A');
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init');
  try {
    execFileSync(process.execPath, [CLI, 'index'], {
      cwd: dir,
      env: writerEnv(gdb, repoId),
      stdio: 'pipe',
      timeout: 90_000,
    });
  } catch (err) {
    const e = err as { stdout?: Buffer; stderr?: Buffer; message?: string };
    throw new Error(
      `writer index failed for ${repoId}:\n${e.stdout ?? ''}\n${e.stderr ?? ''}\n${e.message ?? ''}`
    );
  }
  return dir;
}

describePg('cross-repo MCP routing over live PostgreSQL', () => {
  let handler!: ToolHandler;
  let router: RepoRouter | undefined;
  let localCg: CodeGraph | undefined;
  let configHome = '';
  const saved: Record<string, string | undefined> = {};
  const dirs: string[] = [];

  beforeAll(async () => {
    pgEnv = await requirePg();
    for (const k of ENV_KEYS) {
      saved[k] = process.env[k];
      delete process.env[k];
    }
    configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-xrmcp-pg-xdg-'));
    egressLog = path.join(configHome, 'egress-violations.jsonl');
    process.env.XDG_CONFIG_HOME = configHome;
    process.env.APPDATA = configHome;
    __clearAttachCachesForTests();

    const dirB = makeRepo(B.gdb, B.repoId, {
      'builder.ts': `export function buildRequest(url: string): string {\n  return retryHook(url);\n}\nexport function retryHook(u: string): string {\n${B_BODY}\n}\n`,
    });
    dirA = makeRepo(A.gdb, A.repoId, {
      'main.ts': `export function handleOrder(id: string): string {\n  return id.toUpperCase();\n}\n`,
    });

    // service-a doubles as the LOCAL project: build its `.spannercg/` workbench
    // with no remote coordinates in the env (purely local, no push).
    execFileSync(process.execPath, [CLI, 'index'], {
      cwd: dirA,
      env: localEnv(),
      stdio: 'pipe',
      timeout: 90_000,
    });
    dirs.push(dirA, dirB);

    localCg = await CodeGraph.open(dirA);
    handler = new ToolHandler(localCg);
    router = new RepoRouter({
      backend: 'postgres',
      instance: 'postgres',
      gcpProjectId: 'postgres',
      database: REG_DB,
      postgresUrl: pgEnv.appUrl,
      repoId: '',
    });
    handler.setRepoRouter(router);
  }, 180_000);

  afterAll(async () => {
    try {
      router?.closeAll();
    } catch {
      /* ignore */
    }
    try {
      localCg?.destroy();
    } catch {
      /* ignore */
    }
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    __clearAttachCachesForTests();
    for (const d of dirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    if (configHome) {
      fs.rmSync(configHome, { recursive: true, force: true });
    }
    if (!pgEnv) return;
    for (const gdb of [A.gdb, B.gdb]) {
      const st = SpannerStore.open(graphCfg(gdb));
      await st.dropDatabase().catch(() => undefined);
      await st.close().catch(() => undefined);
    }
    const regSt = RegistryStore.open(regCfg(REG_DB));
    await regSt.dropDatabase().catch(() => undefined);
    await regSt.close().catch(() => undefined);
    await pgEnv.stop();
  }, 90_000);

  const text = (r: { content: { text: string }[] }) => r.content.map((c) => c.text).join('\n');

  it('explore repo:"library-b" returns library-b\'s flow + stored body (service-a is local)', async () => {
    const r = await handler.execute('spannercg_explore', {
      query: 'buildRequest retryHook',
      repo: 'library-b',
    });
    const out = text(r);
    expect(r.isError).not.toBe(true);
    expect(out).toContain('buildRequest');
    expect(out).toContain('retryHook');
    expect(out).toContain("u + '?retry=1'");
  }, 60_000);

  it('the local path (no repo) still answers about service-a', async () => {
    const r = await handler.execute('spannercg_node', {
      symbol: 'handleOrder',
      includeCode: true,
    });
    const out = text(r);
    expect(out).toContain('handleOrder');
    expect(out).toContain('toUpperCase');
  });

  it('spannercg_list_repos lists both repos registered in PostgresRegistryStore', async () => {
    const r = await handler.execute('spannercg_list_repos', {});
    const out = text(r);
    expect(out).toContain('acme/service-a');
    expect(out).toContain('acme/library-b');

    const reg = RegistryStore.open(regCfg(REG_DB));
    try {
      const rows = await reg.listRepos();
      expect(rows.map((x) => x.repo_id).sort()).toEqual(['acme/library-b', 'acme/service-a']);
      expect(rows.find((x) => x.repo_id === 'acme/library-b')?.graph_database).toBe(B.gdb);
      expect(rows.find((x) => x.repo_id === 'acme/service-a')?.graph_database).toBe(A.gdb);
    } finally {
      await reg.close();
    }
  });

  it('an unknown repo self-heals with a success-shaped list (never isError, zero password leakage)', async () => {
    const r = await handler.execute('spannercg_explore', { query: 'x', repo: 'nonesuch' });
    const out = text(r);
    expect(r.isError).not.toBe(true);
    expect(out).toContain('acme/library-b');
    if (pgEnv.appPassword) {
      expect(out).not.toContain(pgEnv.appPassword);
    }
  });

  it('a unique short name resolves (library-b via "library-b") with zero GCP egress', async () => {
    const r = await handler.execute('spannercg_search', {
      query: 'buildRequest',
      repo: 'library-b',
    });
    expect(text(r)).toContain('buildRequest');
    expect(fs.existsSync(egressLog)).toBe(false);
  });
});

/**
 * PostgreSQL Parity Port of `__tests__/cross-repo-failures-omni.test.ts`
 * (`__tests__/cross-repo-failures-pg.test.ts`).
 *
 * Adversarial cross-repo serving failure matrix (`F1..F20`) over a LIVE
 * PostgreSQL 18+ server under the non-superuser `pgEnv.appUrl` role with
 * `egress-guard.cjs` enforced:
 *   - Machine-config-only model: every fixture repo commits ONLY `{ repoId }`.
 *   - Every degenerate repo state and lifecycle race (unknown/ambiguous/hostile
 *     repo names, missing PostgreSQL graph schema, unstamped graph schema,
 *     mid-session `DROP SCHEMA CASCADE` + `purgeRepo`, unreachable PostgreSQL
 *     registry, missing `file_contents` table (`42P01`), missing stored source
 *     bodies, config-leaf secrets, read-only attach mode, concurrent calls,
 *     and incremental `sync` body updates) degrades gracefully into
 *     SUCCESS-shaped responses (never `isError`, never raw stack frames, never
 *     disturbing the local project, and never leaking secrets or DB passwords).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import CodeGraph from '../src/index';
import { quotePgSchema } from '../src/backends/postgres/pg-ident';
import { closePostgresPool } from '../src/backends/postgres/pg-pool';
import { __clearAttachCachesForTests } from '../src/db/attach-resolver';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { RepoRouter } from '../src/mcp/repo-router';
import { ToolHandler } from '../src/mcp/tools';
import { RegistryStore, type RegistryConfig } from '../src/registry/registry-store';
import {
  createScopedPgPool,
  describePg,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

const CLI = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');
const SECRET = 'sk-live-XREPO-NOLEAK-9f2c';
const UNREACHABLE_SECRET = 'pw_unreach_NOLEAK_77c1';
const UNREACHABLE_PG_URL = `postgresql://cg_unreach:${UNREACHABLE_SECRET}@127.0.0.1:1/spannercg`;

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

const RUN = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
const REG = `reg-xrf-${RUN}`;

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
let egressLog = '';
const dirs: string[] = [];
const graphDbs: string[] = [];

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

function writerEnv(
  gdb: string,
  repoId: string,
  extra: Record<string, string> = {}
): NodeJS.ProcessEnv {
  return {
    ...process.env,
    ...childGuardEnv(),
    SPANNERCG_NO_WATCHDOG: '1',
    SPANNERCG_WASM_RELAUNCHED: '1',
    SPANNERCG_STORE_SOURCE: '1',
    SPANNERCG_SPANNER_BACKEND: 'postgres',
    SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
    SPANNERCG_SPANNER_DATABASE: gdb,
    SPANNERCG_REGISTRY_DATABASE: REG,
    SPANNERCG_REGISTRY_REPO_ID: repoId,
    ...extra,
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

function makeRepo(
  gdb: string,
  repoId: string,
  files: Record<string, string>,
  extraEnv: Record<string, string> = {}
): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-xrf-pg-'));
  dirs.push(dir);
  for (const [f, c] of Object.entries(files)) {
    const abs = path.join(dir, f);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, c);
  }
  fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId }));
  const git = (...a: string[]) => execFileSync('git', a, { cwd: dir, stdio: 'pipe' });
  git('init', '-q');
  git('add', '-A');
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init');
  try {
    execFileSync(process.execPath, [CLI, 'index'], {
      cwd: dir,
      env: writerEnv(gdb, repoId, extraEnv),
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

describePg('cross-repo serving failure matrix over live PostgreSQL', () => {
  let handler!: ToolHandler;
  let localCg: CodeGraph | undefined;
  let router!: RepoRouter;
  let configHome = '';
  const saved: Record<string, string | undefined> = {};

  const GOOD = { gdb: `cg-xrf-good-${RUN}`, repoId: 'acme/good-lib' };
  const LOCAL = { gdb: `cg-xrf-local-${RUN}`, repoId: 'acme/local-svc' };
  const SECRETREPO = { gdb: `cg-xrf-secret-${RUN}`, repoId: 'acme/secret-cfg' };
  const GHOST = { gdb: `cg-xrf-ghost-${RUN}`, repoId: 'acme/ghost' };
  const DUPE1 = 'acme/team-a/payments';
  const DUPE2 = 'acme/team-b/payments';

  beforeAll(async () => {
    pgEnv = await requirePg();
    for (const k of ENV_KEYS) {
      saved[k] = process.env[k];
      delete process.env[k];
    }
    configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-xrf-pg-xdg-'));
    egressLog = path.join(configHome, 'egress-violations.jsonl');
    process.env.XDG_CONFIG_HOME = configHome;
    process.env.APPDATA = configHome;
    __clearAttachCachesForTests();

    makeRepo(GOOD.gdb, GOOD.repoId, {
      'lib.ts': `export function goodFn(x: string): string {\n  return helperFn(x);\n}\nexport function helperFn(s: string): string {\n  return s.trim() + '!';\n}\n`,
    });
    const localDir = makeRepo(LOCAL.gdb, LOCAL.repoId, {
      'main.ts': `export function localFn(id: string): string {\n  return id.toUpperCase();\n}\n`,
    });
    makeRepo(SECRETREPO.gdb, SECRETREPO.repoId, {
      'pom.xml':
        '<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId></dependency></dependencies></project>\n',
      'src/main/resources/application.properties': `server.port=8080\nspring.datasource.password=${SECRET}\n`,
      'src/main/java/com/example/DataConfig.java':
        'package com.example;\nimport org.springframework.beans.factory.annotation.Value;\npublic class DataConfig {\n  @Value("${spring.datasource.password}") private String dbPass;\n}\n',
    });
    makeRepo(`cg-xrf-d1-${RUN}`, DUPE1, {
      'a.ts': 'export function payFn(): number { return 1; }\n',
    });
    makeRepo(`cg-xrf-d2-${RUN}`, DUPE2, {
      'b.ts': 'export function payFn(): number { return 2; }\n',
    });
    graphDbs.push(GOOD.gdb, LOCAL.gdb, SECRETREPO.gdb, `cg-xrf-d1-${RUN}`, `cg-xrf-d2-${RUN}`);

    // local-svc doubles as the LOCAL project: build its `.spannercg/` workbench
    // with no remote coordinates in the env.
    execFileSync(process.execPath, [CLI, 'index'], {
      cwd: localDir,
      env: localEnv(),
      stdio: 'pipe',
      timeout: 90_000,
    });

    // GHOST: a registry row pointing at a PostgreSQL graph schema that was NEVER created.
    const reg = await RegistryStore.openOrCreate(regCfg(REG));
    try {
      await reg.ensureRepo(GHOST.repoId, { graphDatabase: GHOST.gdb });
    } finally {
      await reg.close().catch(() => undefined);
    }

    localCg = await CodeGraph.open(localDir);
    handler = new ToolHandler(localCg);
    router = new RepoRouter({
      backend: 'postgres',
      instance: 'postgres',
      gcpProjectId: 'postgres',
      database: REG,
      postgresUrl: pgEnv.appUrl,
      repoId: '',
    });
    handler.setRepoRouter(router);
  }, 300_000);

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
    for (const db of graphDbs) {
      const st = SpannerStore.open(graphCfg(db));
      await st.dropDatabase().catch(() => undefined);
      await st.close().catch(() => undefined);
    }
    const regSt = RegistryStore.open(regCfg(REG));
    await regSt.dropDatabase().catch(() => undefined);
    await regSt.close().catch(() => undefined);
    await pgEnv.stop();
  }, 120_000);

  const text = (r: { content: { text: string }[] }) => r.content.map((c) => c.text).join('\n');
  const call = (name: string, args: Record<string, unknown>) => handler.execute(name, args);

  it('F1: unknown repo name -> success-shaped served list, never isError', async () => {
    const r = await call('spannercg_explore', { query: 'x', repo: 'does-not-exist' });
    expect(r.isError).not.toBe(true);
    expect(text(r)).toContain('acme/good-lib');
  });

  it('F2: ambiguous short name -> candidates listed, never guesses', async () => {
    const r = await call('spannercg_explore', { query: 'payFn', repo: 'payments' });
    expect(r.isError).not.toBe(true);
    const out = text(r);
    expect(out).toContain(DUPE1);
    expect(out).toContain(DUPE2);
  });

  it('F3: whitespace `repo` falls back to the local project', async () => {
    const r = await call('spannercg_node', { symbol: 'localFn', includeCode: true, repo: '   ' });
    expect(text(r)).toContain('localFn');
    expect(text(r)).toContain('toUpperCase');
  });

  it('F4: exact repo id resolves and serves that repo', async () => {
    const r = await call('spannercg_node', {
      symbol: 'goodFn',
      includeCode: true,
      repo: 'acme/good-lib',
    });
    expect(text(r)).toContain('goodFn');
    expect(text(r)).toContain('helperFn');
  });

  it('F5: repo whose PostgreSQL graph schema does not exist -> success-shaped guidance, never isError/crash', async () => {
    const r = await call('spannercg_explore', { query: 'anything', repo: 'ghost' });
    const out = text(r);
    expect(r.isError).not.toBe(true);
    expect(out.toLowerCase()).not.toContain('schema_version');
    expect(out).not.toMatch(/at .*\(.*:\d+:\d+\)/);
    if (pgEnv.appPassword) {
      expect(out).not.toContain(pgEnv.appPassword);
    }
  });

  it('F6: cross-repo spannercg_node on a config-leaf never leaks the secret value', async () => {
    for (const args of [
      { symbol: 'password', includeCode: true, repo: 'secret-cfg' },
      { symbol: 'password', file: 'application.properties', includeCode: true, repo: 'secret-cfg' },
      { file: 'application.properties', repo: 'secret-cfg' },
    ]) {
      const r = await call('spannercg_node', args);
      expect(text(r), JSON.stringify(args)).not.toContain(SECRET);
    }
  });

  it('F7: a repo dropped mid-session (DROP SCHEMA CASCADE + purgeRepo) self-heals on the next call', async () => {
    const gdb = `cg-xrf-ephemeral-${RUN}`;
    makeRepo(gdb, 'acme/ephemeral', {
      'e.ts': 'export function ephFn(): number { return 7; }\n',
    });
    graphDbs.push(gdb);

    const warm = await call('spannercg_search', { query: 'ephFn', repo: 'ephemeral' });
    expect(text(warm)).toContain('ephFn');

    // Drop the PostgreSQL graph schema out from under the cached handle + purge the registry row.
    const g = SpannerStore.open(graphCfg(gdb));
    await g.dropDatabase().catch(() => undefined);
    await g.close().catch(() => undefined);
    const reg = RegistryStore.open(regCfg(REG));
    await reg.purgeRepo('acme/ephemeral').catch(() => undefined);
    await reg.close().catch(() => undefined);

    const after = await call('spannercg_explore', { query: 'ephFn', repo: 'ephemeral' });
    expect(after.isError).not.toBe(true);
    if (pgEnv.appPassword) {
      expect(text(after)).not.toContain(pgEnv.appPassword);
    }
  }, 120_000);

  it('F8: the local (no-repo) path keeps working after cross-repo failures', async () => {
    const r = await call('spannercg_node', { symbol: 'localFn', includeCode: true });
    expect(text(r)).toContain('localFn');
    expect(text(r)).toContain('toUpperCase');
  });

  it('F9: a router pointed at an unreachable PostgreSQL registry fails cross-repo gracefully without leaking passwords, never isError', async () => {
    const badRouter = new RepoRouter({
      backend: 'postgres',
      instance: 'postgres',
      gcpProjectId: 'postgres',
      database: REG,
      postgresUrl: UNREACHABLE_PG_URL,
      repoId: '',
    });
    const badHandler = new ToolHandler(localCg!);
    badHandler.setRepoRouter(badRouter);
    try {
      const t0 = Date.now();
      const r = await badHandler.execute('spannercg_explore', { query: 'x', repo: 'good-lib' });
      const out = text(r);
      expect(r.isError).not.toBe(true);
      expect(Date.now() - t0).toBeLessThan(30_000);
      expect(out).not.toContain(UNREACHABLE_SECRET);

      const local = await badHandler.execute('spannercg_node', {
        symbol: 'localFn',
        includeCode: true,
      });
      expect(text(local)).toContain('localFn');
    } finally {
      badRouter.closeAll();
      await closePostgresPool(UNREACHABLE_PG_URL).catch(() => undefined);
    }
  }, 45_000);

  it('F10: a cross-repo target is attach mode (read-only); indexing is refused', async () => {
    const res = await router.resolve('good-lib');
    expect(res.ok).toBe(true);
    if (res.ok) {
      const cg = await router.open(res.repo);
      expect(cg.isAttached()).toBe(true);
      const result = await cg.indexAll().catch(() => ({ success: false }));
      expect(result.success).toBe(false);
      expect((await cg.getStats()).nodeCount).toBeGreaterThan(0);
    }
  });

  it('F11: cross-repo explore of a repo with no stored source degrades to a skeleton, never isError', async () => {
    const gdb = `cg-xrf-nobody-${RUN}`;
    makeRepo(
      gdb,
      'acme/no-body',
      {
        'n.ts': 'export function noBodyFn(x: number): number {\n  return x * 2;\n}\n',
      },
      { SPANNERCG_STORE_SOURCE: '' }
    );
    graphDbs.push(gdb);
    await router.listRepos(true);

    const r = await call('spannercg_explore', { query: 'noBodyFn', repo: 'no-body' });
    expect(r.isError).not.toBe(true);
    const out = text(r);
    expect(out).toContain('Symbols & Signatures');
    expect(out).toContain('n.ts');
    expect(out).toContain('noBodyFn');
    expect(out).not.toContain('return x * 2');

    const nodeRes = await call('spannercg_node', {
      symbol: 'noBodyFn',
      includeCode: true,
      repo: 'no-body',
    });
    expect(nodeRes.isError).not.toBe(true);
    expect(text(nodeRes)).toContain('noBodyFn');
    expect(text(nodeRes)).toContain('Source code is not stored in Spanner');
    expect(text(nodeRes)).not.toContain('return x * 2');
  }, 120_000);

  it('F12: two different remote repos in one session stay isolated', async () => {
    const a = await call('spannercg_node', {
      symbol: 'goodFn',
      includeCode: true,
      repo: 'good-lib',
    });
    const b = await call('spannercg_search', { query: 'payFn', repo: 'team-a/payments' });
    expect(text(a)).toContain('helperFn');
    expect(text(a)).not.toContain('payFn');
    expect(text(b)).toContain('payFn');
    expect(text(b)).not.toContain('goodFn');
  });

  it('F13: repo naming the local project resolves through the router and serves it', async () => {
    const r = await call('spannercg_node', {
      symbol: 'localFn',
      includeCode: true,
      repo: 'local-svc',
    });
    expect(r.isError).not.toBe(true);
    expect(text(r)).toContain('localFn');
    expect(text(r)).toContain('toUpperCase');
  });

  it('F14: concurrent cross-repo calls to different repos each return the right repo', async () => {
    const [good, pay, local] = await Promise.all([
      call('spannercg_search', { query: 'goodFn', repo: 'good-lib' }),
      call('spannercg_search', { query: 'payFn', repo: 'team-b/payments' }),
      call('spannercg_search', { query: 'localFn' }),
    ]);
    expect(text(good)).toContain('goodFn');
    expect(text(pay)).toContain('payFn');
    expect(text(local)).toContain('localFn');
  });

  it('F15: an incremental sync updates the cross-repo stored body', async () => {
    const gdb = `cg-xrf-upd-${RUN}`;
    const dir = makeRepo(gdb, 'acme/updrepo', {
      'u.ts': 'export function updFn(): string {\n  return "ORIGINAL_BODY";\n}\n',
    });
    graphDbs.push(gdb);

    fs.writeFileSync(
      path.join(dir, 'u.ts'),
      'export function updFn(): string {\n  return "UPDATED_BODY";\n}\n'
    );
    const git = (...a: string[]) => execFileSync('git', a, { cwd: dir, stdio: 'pipe' });
    git('add', '-A');
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'edit');
    execFileSync(process.execPath, [CLI, 'sync'], {
      cwd: dir,
      env: writerEnv(gdb, 'acme/updrepo'),
      stdio: 'pipe',
      timeout: 90_000,
    });

    await router.listRepos(true);
    const r = await call('spannercg_node', {
      symbol: 'updFn',
      includeCode: true,
      repo: 'updrepo',
    });
    expect(text(r)).toContain('UPDATED_BODY');
    expect(text(r)).not.toContain('ORIGINAL_BODY');
  }, 120_000);

  it('F16: traversal / injection repo names resolve to unknown, never crash or escape', async () => {
    for (const name of [
      '../../etc/passwd',
      'acme/good-lib; DROP TABLE repos',
      '%00',
      "a' OR '1'='1",
    ]) {
      const r = await call('spannercg_search', { query: 'x', repo: name });
      expect(r.isError, name).not.toBe(true);
      expect(text(r), name).not.toContain('root:');
    }
  });

  it('F17: spannercg_list_repos during a PostgreSQL registry outage is success-shaped without password leakage, never isError', async () => {
    const badRouter = new RepoRouter({
      backend: 'postgres',
      instance: 'postgres',
      gcpProjectId: 'postgres',
      database: REG,
      postgresUrl: UNREACHABLE_PG_URL,
      repoId: '',
    });
    const badHandler = new ToolHandler(localCg!);
    badHandler.setRepoRouter(badRouter);
    try {
      const r = await badHandler.execute('spannercg_list_repos', {});
      const out = text(r);
      expect(r.isError).not.toBe(true);
      expect(out.toLowerCase()).toMatch(/unreachable|unavailable|retry/);
      expect(out).not.toContain(UNREACHABLE_SECRET);
    } finally {
      badRouter.closeAll();
      await closePostgresPool(UNREACHABLE_PG_URL).catch(() => undefined);
    }
  }, 45_000);

  it('F18: a listed repo whose PostgreSQL graph schema exists but is unstamped -> success-shaped guidance, never isError', async () => {
    const gdb = `cg-xrf-unstamped-${RUN}`;
    const unstamped = await SpannerStore.create(graphCfg(gdb));
    await unstamped.close().catch(() => undefined);
    graphDbs.push(gdb);

    const reg = await RegistryStore.openOrCreate(regCfg(REG));
    try {
      await reg.ensureRepo('acme/unstamped', { graphDatabase: gdb });
    } finally {
      await reg.close().catch(() => undefined);
    }

    await router.listRepos(true);
    const r = await call('spannercg_explore', { query: 'x', repo: 'unstamped' });
    const out = text(r);
    expect(r.isError).not.toBe(true);
    expect(out.toLowerCase()).not.toContain('internal spannercg error');
    expect(out).not.toMatch(/at .*\(.*:\d+:\d+\)/);
  }, 60_000);

  it('F19: storing bodies to a pre-file_contents PostgreSQL schema (42P01) degrades without throwing, matching the read path', async () => {
    const gdb = `cg-xrf-notable-${RUN}`;
    makeRepo(gdb, 'acme/notable', {
      'lib.ts': 'export function tblFn(): number { return 1; }\n',
    });
    graphDbs.push(gdb);

    const pool = createScopedPgPool(pgEnv.appUrl, { max: 1 });
    try {
      await pool.query(`DROP TABLE ${quotePgSchema(gdb)}.file_contents`);
    } finally {
      await pool.end();
    }

    const store = SpannerStore.open(graphCfg(gdb));
    try {
      await expect(
        store.putFileContents([{ path: 'lib.ts', content: 'x', contentHash: 'h' }])
      ).resolves.toBeUndefined();
      expect((await store.getFileContents(['lib.ts'])).size).toBe(0);
    } finally {
      await store.close().catch(() => undefined);
    }
  }, 60_000);

  it('F20: the synthetic display root is a flattened non-existent path (no traversal) with zero GCP egress', async () => {
    const cg = await router.open({
      repoId: '../../etc',
      graphDatabase: GOOD.gdb,
      headSha: null,
      languages: null,
      updatedAt: new Date(0).toISOString(),
    });
    const root = cg.getProjectRoot();
    expect(root).not.toContain('..');
    expect(fs.existsSync(root)).toBe(false);
    expect(fs.existsSync(egressLog)).toBe(false);
  });
});

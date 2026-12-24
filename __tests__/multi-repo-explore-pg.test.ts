/**
 * PostgreSQL Parity Port of `__tests__/multi-repo-explore-omni.test.ts` +
 * `REQ-PAR-01` Single-Database Schema-per-Repo Shared-Pool Verification
 * (`__tests__/multi-repo-explore-pg.test.ts`).
 *
 * Verifies against a LIVE PostgreSQL 18+ server under the non-superuser
 * `pgEnv.appUrl` role with `egress-guard.cjs` enforced:
 *   1. Three distinct repositories (`payments`, `inventory`, `gateway`) indexed
 *      into separate PostgreSQL schemas (`cg-*`) inside ONE database and
 *      registered in ONE shared catalog schema (`PostgresRegistryStore`).
 *   2. MCP `spannercg_explore` (local default project vs `repo: <id>` vs
 *      unique-suffix short name) and `spannercg_list_repos`, proving strict
 *      bidirectional symbol isolation with zero bleed-through.
 *   3. CLI `spannercg explore` (riding the warm background daemon) for both
 *      local and `--repo` remote targets, matching MCP output byte-for-byte.
 *   4. `REQ-PAR-01` Shared-Pool & Handle Eviction Invariant:
 *      - All `PostgresGraphStore` and `PostgresRegistryStore` handles across
 *        `RepoRouter` and direct opens share ONE process-wide `pg.Pool`
 *        singleton (`getSharedPostgresPool` `===` identity, `getActivePostgresPoolCount() === 1`,
 *        and bounded PostgreSQL backend connections `<= DEFAULT_PG_POOL_MAX`).
 *      - Closing or evicting individual repo store / `RepoRouter` handles keeps
 *        the shared `pg.Pool` healthy for all remaining and newly opened repos.
 */

import { it, expect, beforeAll, afterAll, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import CodeGraph from '../src/index';
import {
  DEFAULT_PG_POOL_MAX,
  getActivePostgresPoolCount,
  getSharedPostgresPool,
  type Pool,
} from '../src/backends/postgres/pg-pool';
import { PostgresGraphStore } from '../src/backends/postgres/postgres-graph-store';
import { PostgresRegistryStore } from '../src/backends/postgres/postgres-registry-store';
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

const uniq = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
const REG_DB = `reg-mr-${uniq}`;

const REPOS = [
  {
    repoId: `acme/payments-${uniq}`,
    db: `cg-mr-pay-${uniq}`,
    files: {
      'src/charge.ts':
        "import { validateCard } from './validate';\nimport { receiptFor } from './receipt';\n" +
        'export function chargeCard(card: string, amount: number): string {\n' +
        '  if (!validateCard(card)) throw new Error("bad card");\n  return receiptFor(amount);\n}\n',
      'src/validate.ts':
        'export function validateCard(card: string): boolean {\n  return card.length === 16;\n}\n',
      'src/receipt.ts':
        'export function receiptFor(amount: number): string {\n  return `receipt:${amount}`;\n}\n',
    },
    flowQuery: 'how does chargeCard validate and produce a receipt? chargeCard validateCard receiptFor',
    ownSymbols: ['chargeCard', 'validateCard', 'receiptFor'],
  },
  {
    repoId: `acme/inventory-${uniq}`,
    db: `cg-mr-inv-${uniq}`,
    files: {
      'src/reserve.ts':
        "import { checkWarehouse } from './warehouse';\nimport { auditLog } from './audit';\n" +
        'export function reserveStock(sku: string, qty: number): boolean {\n' +
        '  const ok = checkWarehouse(sku) >= qty;\n  auditLog(`reserve ${sku}`);\n  return ok;\n}\n',
      'src/warehouse.ts':
        'export function checkWarehouse(sku: string): number {\n  return sku.length * 7;\n}\n',
      'src/audit.ts':
        'export function auditLog(entry: string): void {\n  console.log(entry);\n}\n',
    },
    flowQuery: 'how does reserveStock check the warehouse? reserveStock checkWarehouse',
    ownSymbols: ['reserveStock', 'checkWarehouse', 'auditLog'],
  },
  {
    repoId: `acme/gateway-${uniq}`,
    db: `cg-mr-gw-${uniq}`,
    files: {
      'src/route.ts':
        "import { authenticate } from './auth';\nimport { forwardToService } from './forward';\n" +
        'export function routeRequest(token: string, target: string): string {\n' +
        '  if (!authenticate(token)) return "401";\n  return forwardToService(target);\n}\n',
      'src/auth.ts':
        'export function authenticate(token: string): boolean {\n  return token.startsWith("v1.");\n}\n',
      'src/forward.ts':
        'export function forwardToService(target: string): string {\n  return `sent:${target}`;\n}\n',
    },
    flowQuery: 'how does routeRequest authenticate? routeRequest authenticate forwardToService',
    ownSymbols: ['routeRequest', 'authenticate', 'forwardToService'],
  },
] as const;

const LOCAL = REPOS[0];
const REMOTE = REPOS[1];
const REMOTE2 = REPOS[2];

const ENV_KEYS = [
  'SPANNERCG_BACKEND',
  'SPANNERCG_POSTGRES_URL',
  'SPANNERCG_POSTGRES_PASSWORD_CMD',
  'SPANNERCG_SPANNER_BACKEND',
  'SPANNERCG_REGISTRY_INSTANCE',
  'SPANNERCG_REGISTRY_PROJECT',
  'SPANNERCG_REGISTRY_DATABASE',
  'SPANNERCG_REGISTRY_ENDPOINT',
  'SPANNERCG_REGISTRY_REPO_ID',
  'SPANNERCG_SPANNER_ENDPOINT',
  'SPANNERCG_SPANNER_INSTANCE',
  'SPANNERCG_SPANNER_DATABASE',
  'SPANNERCG_SPANNER_PROJECT',
  'XDG_CONFIG_HOME',
  'APPDATA',
] as const;

describePg('multi-repo explore & shared pg.Pool tenancy over live PostgreSQL (REQ-PAR-01)', () => {
  let pgEnv!: PgTestEnvironment;
  const dirs = new Map<string, string>();
  let configHome = '';
  let egressLog = '';
  const saved: Record<string, string | undefined> = {};
  let handler: ToolHandler | null = null;
  const mcpText = new Map<string, string>();
  let localCg: CodeGraph | null = null;
  let router: RepoRouter | null = null;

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
      ...(isLoopback(pgEnv.host)
        ? {
            NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
            SPANNERCG_EGRESS_LOG: egressLog,
          }
        : {}),
    };
  }

  const writerEnv = (r: { repoId: string; db: string }): NodeJS.ProcessEnv => ({
    ...process.env,
    ...childGuardEnv(),
    SPANNERCG_NO_WATCH: '1',
    SPANNERCG_STORE_SOURCE: '1',
    SPANNERCG_SPANNER_BACKEND: 'postgres',
    SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
    SPANNERCG_SPANNER_DATABASE: r.db,
    SPANNERCG_REGISTRY_DATABASE: REG_DB,
    SPANNERCG_REGISTRY_REPO_ID: r.repoId,
  });

  const readerEnv = (): NodeJS.ProcessEnv => ({
    ...process.env,
    ...childGuardEnv(),
    SPANNERCG_SPANNER_BACKEND: 'postgres',
    SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
    SPANNERCG_REGISTRY_DATABASE: REG_DB,
  });

  beforeAll(async () => {
    pgEnv = await requirePg();
    for (const k of ENV_KEYS) {
      saved[k] = process.env[k];
      delete process.env[k];
    }
    configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-mr-pg-xdg-'));
    egressLog = path.join(configHome, 'egress-violations.jsonl');
    process.env.XDG_CONFIG_HOME = configHome;
    process.env.APPDATA = configHome;
    __clearAttachCachesForTests();

    const reg = await RegistryStore.create(regCfg(REG_DB));
    await reg.close();

    // Index all three codebases into distinct PostgreSQL schemas via the built CLI
    for (const r of REPOS) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `cg-mr-pg-${r.repoId.split('/')[1]}-`));
      dirs.set(r.repoId, dir);
      for (const [rel, body] of Object.entries(r.files)) {
        fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        fs.writeFileSync(path.join(dir, rel), body);
      }
      fs.writeFileSync(
        path.join(dir, 'spannercg.json'),
        JSON.stringify({ repoId: r.repoId }, null, 2)
      );
      execFileSync('git', ['init', '-q'], { cwd: dir });
      execFileSync('git', ['add', '-A'], { cwd: dir });
      execFileSync(
        'git',
        ['-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'fixture'],
        { cwd: dir }
      );
      try {
        execFileSync(process.execPath, [CLI, 'index', dir], {
          stdio: 'pipe',
          timeout: 120_000,
          env: writerEnv(r),
        });
      } catch (err) {
        const e = err as { stdout?: Buffer; stderr?: Buffer; message?: string };
        throw new Error(
          `writer index failed for ${r.repoId}:\n${e.stdout ?? ''}\n${e.stderr ?? ''}\n${e.message ?? ''}`
        );
      }
    }

    // payments doubles as the LOCAL project: build its `.spannercg/` workbench
    // with NO remote coordinates in the env.
    execFileSync(process.execPath, [CLI, 'index', dirs.get(LOCAL.repoId)!], {
      stdio: 'pipe',
      timeout: 120_000,
      env: { ...process.env, ...childGuardEnv(), SPANNERCG_NO_WATCH: '1' },
    });

    localCg = await CodeGraph.openForQueries(dirs.get(LOCAL.repoId)!);
    handler = new ToolHandler(localCg);
    router = new RepoRouter({
      backend: 'postgres',
      gcpProjectId: 'postgres',
      instance: 'postgres',
      database: REG_DB,
      postgresUrl: pgEnv.appUrl,
      repoId: LOCAL.repoId,
    });
    handler.setRepoRouter(router);
  }, 300_000);

  afterAll(async () => {
    try {
      router?.closeAll();
    } catch {
      /* teardown */
    }
    try {
      handler?.setRepoRouter(null);
    } catch {
      /* teardown */
    }
    try {
      await localCg?.close();
    } catch {
      /* teardown */
    }

    // Reap any daemons the CLI tests spawned.
    await reapSpawnedDaemons();

    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    __clearAttachCachesForTests();
    for (const dir of dirs.values()) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    if (configHome) {
      fs.rmSync(configHome, { recursive: true, force: true });
    }

    if (!pgEnv) return;
    for (const r of REPOS) {
      const gSt = SpannerStore.open(graphCfg(r.db));
      await gSt.dropDatabase().catch(() => undefined);
      await gSt.close().catch(() => undefined);
    }
    const regSt = RegistryStore.open(regCfg(REG_DB));
    await regSt.dropDatabase().catch(() => undefined);
    await regSt.close().catch(() => undefined);
    await pgEnv.stop();
  }, 120_000);

  async function reapSpawnedDaemons(): Promise<void> {
    const { getDaemonPidPath, getDaemonRuntimeDir } = await import('../src/mcp/daemon-paths');
    const killedPids: number[] = [];
    for (const dir of dirs.values()) {
      const canonical = (() => {
        try {
          return fs.realpathSync(dir);
        } catch {
          return path.resolve(dir);
        }
      })();
      try {
        const rec = JSON.parse(fs.readFileSync(getDaemonPidPath(canonical), 'utf8')) as {
          pid?: number;
        };
        if (rec.pid) {
          process.kill(rec.pid);
          killedPids.push(rec.pid);
        }
      } catch {
        /* none */
      }
      fs.rmSync(getDaemonRuntimeDir(canonical), { recursive: true, force: true });
    }
    if (killedPids.length > 0) {
      const deadline = Date.now() + 2_000;
      while (Date.now() < deadline) {
        const anyAlive = killedPids.some((pid) => {
          try {
            process.kill(pid, 0);
            return true;
          } catch {
            return false;
          }
        });
        if (!anyAlive) break;
        await new Promise((r) => setTimeout(r, 25));
      }
      // Allow kernel TCP socket FIN teardown so PostgreSQL releases backend slots
      await new Promise((r) => setTimeout(r, 60));
    }
  }

  function unwrapPgGraphStore(cg: CodeGraph): PostgresGraphStore {
    const rawStore = (cg as unknown as { store: unknown }).store;
    const innerStore =
      (rawStore as { inner?: unknown } | null)?.inner !== undefined
        ? (rawStore as { inner: unknown }).inner
        : rawStore;
    expect(innerStore).toBeInstanceOf(PostgresGraphStore);
    return innerStore as PostgresGraphStore;
  }

  // ── MCP: the agent's surface ──

  it('MCP explore, no repo param -> the LOCAL repo answers, uncontaminated', async () => {
    const res = await handler!.execute('spannercg_explore', { query: LOCAL.flowQuery });
    expect(res.isError).toBeUndefined();
    const text = res.content[0]!.text;
    mcpText.set('local', text);
    for (const sym of LOCAL.ownSymbols) expect(text).toContain(sym);
    expect(text).toContain('chargeCard(card: string, amount: number)');
    for (const sym of REMOTE.ownSymbols) expect(text).not.toContain(sym);
  }, 60_000);

  it('MCP explore, repo: inventory -> the REMOTE repo answers, checkout-free', async () => {
    const res = await handler!.execute('spannercg_explore', {
      query: REMOTE.flowQuery,
      repo: REMOTE.repoId,
    });
    expect(res.isError).toBeUndefined();
    const text = res.content[0]!.text;
    mcpText.set('remote', text);
    for (const sym of REMOTE.ownSymbols) expect(text).toContain(sym);
    expect(text).toContain('checkWarehouse(sku)');
    for (const sym of LOCAL.ownSymbols) expect(text).not.toContain(sym);
  }, 60_000);

  it('MCP explore, repo: gateway (unique-suffix name) -> resolves and answers', async () => {
    const res = await handler!.execute('spannercg_explore', {
      query: REMOTE2.flowQuery,
      repo: `gateway-${uniq}`,
    });
    expect(res.isError).toBeUndefined();
    const text = res.content[0]!.text;
    for (const sym of REMOTE2.ownSymbols) expect(text).toContain(sym);
  }, 60_000);

  it('MCP list_repos shows all three', async () => {
    const res = await handler!.execute('spannercg_list_repos', {});
    expect(res.isError).toBeUndefined();
    for (const r of REPOS) expect(res.content[0]!.text).toContain(r.repoId);
  }, 60_000);

  // ── CLI: the human's surface (rides the daemon) ──

  it('CLI explore in the local repo -> local answer matching MCP byte-for-byte', () => {
    const out = execFileSync(
      process.execPath,
      [CLI, 'explore', LOCAL.flowQuery, '-p', dirs.get(LOCAL.repoId)!],
      { encoding: 'utf8', timeout: 120_000, env: readerEnv() }
    );
    for (const sym of LOCAL.ownSymbols) expect(out).toContain(sym);
    for (const sym of REMOTE.ownSymbols) expect(out).not.toContain(sym);
    expect(out.trim()).toBe(mcpText.get('local')!.trim());
  }, 130_000);

  it('CLI explore --repo inventory from the payments checkout -> remote answer matching MCP byte-for-byte', () => {
    const out = execFileSync(
      process.execPath,
      [CLI, 'explore', REMOTE.flowQuery, '-p', dirs.get(LOCAL.repoId)!, '--repo', REMOTE.repoId],
      { encoding: 'utf8', timeout: 120_000, env: readerEnv() }
    );
    for (const sym of REMOTE.ownSymbols) expect(out).toContain(sym);
    for (const sym of LOCAL.ownSymbols) expect(out).not.toContain(sym);
    expect(out.trim()).toBe(mcpText.get('remote')!.trim());
  }, 130_000);

  // ── REQ-PAR-01: Single-database shared pg.Pool & handle eviction health ──

  it('REQ-PAR-01: multiple RepoRouter, PostgresGraphStore, and PostgresRegistryStore handles share ONE process-wide pg.Pool and survive individual handle close + SPANNERCG_REPO_HANDLE_CEILING=2 LRU eviction', async () => {
    // Reap any CLI background daemon children spawned in earlier tests so idle
    // daemon pool sockets cannot inflate `pg_stat_activity` for `current_user`.
    await reapSpawnedDaemons();

    const sharedPool = getSharedPostgresPool(pgEnv.appUrl);
    expect(getActivePostgresPoolCount()).toBe(1);

    // Open RepoRouter handles for all 3 repos + direct graph & registry handles
    const routerCgs: CodeGraph[] = [];
    for (const r of REPOS) {
      const resolved = await router!.resolve(r.repoId);
      expect(resolved.ok).toBe(true);
      if (resolved.ok) {
        routerCgs.push(await router!.open(resolved.repo));
      }
    }
    expect(routerCgs).toHaveLength(3);

    const directGraphs = REPOS.map((r) => SpannerStore.open(graphCfg(r.db)));
    const directRegA = RegistryStore.open(regCfg(REG_DB));
    const directRegB = RegistryStore.open(regCfg(REG_DB));

    try {
      // 1. Every store instance (`RepoRouter` attached stores, direct `PostgresGraphStore`s,
      //    and `PostgresRegistryStore`s) holds the EXACT same `pg.Pool` singleton reference!
      for (const cg of routerCgs) {
        const innerStore = unwrapPgGraphStore(cg);
        const innerPool = (innerStore as unknown as { pool: Pool }).pool;
        expect(innerPool).toBe(sharedPool);
      }
      for (const g of directGraphs) {
        expect(g).toBeInstanceOf(PostgresGraphStore);
        expect((g as unknown as { pool: Pool }).pool).toBe(sharedPool);
      }
      for (const reg of [directRegA, directRegB]) {
        expect(reg).toBeInstanceOf(PostgresRegistryStore);
        expect((reg as unknown as { pool: Pool }).pool).toBe(sharedPool);
      }
      expect(getActivePostgresPoolCount()).toBe(1);

      // 2. Concurrent multi-repo + registry query burst stays strictly within `DEFAULT_PG_POOL_MAX`
      const burstResults = await Promise.all([
        ...directGraphs.map((g) => g.getNodeAndEdgeCount()),
        ...routerCgs.map((cg) => cg.getStats()),
        directRegA.listRepos(),
        directRegB.getRepo(REMOTE.repoId),
        handler!.execute('spannercg_explore', { query: REMOTE.flowQuery, repo: REMOTE.repoId }),
        handler!.execute('spannercg_explore', { query: REMOTE2.flowQuery, repo: REMOTE2.repoId }),
      ]);
      expect(burstResults.length).toBe(10);
      expect(sharedPool.totalCount).toBeGreaterThanOrEqual(1);
      expect(sharedPool.totalCount).toBeLessThanOrEqual(DEFAULT_PG_POOL_MAX);

      const actRes = await sharedPool.query<{ backends: number }>(
        `SELECT COUNT(*) AS backends
         FROM pg_stat_activity
         WHERE datname = current_database()
           AND usename = current_user`
      );
      expect(actRes.rows[0]!.backends).toBeGreaterThanOrEqual(1);
      expect(actRes.rows[0]!.backends).toBeLessThanOrEqual(DEFAULT_PG_POOL_MAX);

      // 3. Closing individual graph & registry store handles marks ONLY those handles
      //    closed without ending the shared `pg.Pool`!
      await directGraphs[0]!.close();
      await directRegA.close();
      await expect(directGraphs[0]!.getNodeAndEdgeCount()).rejects.toThrow(/is closed/);
      await expect(directRegA.listRepos()).rejects.toThrow(/is closed/);
      expect((sharedPool as unknown as { ended?: boolean }).ended).not.toBe(true);
      expect(getActivePostgresPoolCount()).toBe(1);

      // Remaining direct handles still query live PostgreSQL seamlessly:
      expect((await directGraphs[1]!.getNodeAndEdgeCount()).nodes).toBeGreaterThan(0);
      expect((await directGraphs[2]!.getNodeAndEdgeCount()).nodes).toBeGreaterThan(0);
      expect((await directRegB.listRepos()).length).toBe(3);

      // 4. True LRU ceiling eviction under `SPANNERCG_REPO_HANDLE_CEILING=2`:
      //    `HANDLE_CEILING` in `src/mcp/repo-router.ts` is evaluated at module load,
      //    so reload `repo-router.ts` with `SPANNERCG_REPO_HANDLE_CEILING=2` while
      //    routing `openGraph`/`listRepos` through the active module's `CodeGraph`
      //    and `RegistryStore` so every handle shares `sharedPool`.
      const savedCeiling = process.env.SPANNERCG_REPO_HANDLE_CEILING;
      let ceilingRouter: { closeAll(): void } | null = null;
      try {
        process.env.SPANNERCG_REPO_HANDLE_CEILING = '2';
        vi.resetModules();
        const { RepoRouter: CeilingRepoRouter } = await import('../src/mcp/repo-router');
        const cRouter = new CeilingRepoRouter(
          {
            backend: 'postgres',
            gcpProjectId: 'postgres',
            instance: 'postgres',
            database: REG_DB,
            postgresUrl: pgEnv.appUrl,
            repoId: '',
          },
          {
            listRepos: () => directRegB.listRepos(),
            openGraph: (cfg, displayRoot) => CodeGraph.openAttachedFromConfig(cfg, displayRoot),
          }
        );
        ceilingRouter = cRouter;

        const r0 = await cRouter.resolve(REPOS[0].repoId);
        const r1 = await cRouter.resolve(REPOS[1].repoId);
        const r2 = await cRouter.resolve(REPOS[2].repoId);
        if (!r0.ok || !r1.ok || !r2.ok) throw new Error('expected all 3 repos to resolve');

        // Open Repo 0 (oldest `lastUsed`) then Repo 1 -> fills ceiling (2 / 2)
        const cCg0 = await cRouter.open(r0.repo);
        await new Promise((r) => setTimeout(r, 15));
        const cCg1 = await cRouter.open(r1.repo);
        await new Promise((r) => setTimeout(r, 15));

        const cStore0 = unwrapPgGraphStore(cCg0);
        const cStore1 = unwrapPgGraphStore(cCg1);
        expect((cStore0 as unknown as { pool: Pool }).pool).toBe(sharedPool);
        expect((cStore1 as unknown as { pool: Pool }).pool).toBe(sharedPool);
        expect((await cCg0.getStats()).nodeCount).toBeGreaterThan(0);
        expect((await cCg1.getStats()).nodeCount).toBeGreaterThan(0);

        // Opening Repo 2 exceeds `HANDLE_CEILING=2` -> evicts LRU handle Repo 0 (`cCg0.destroy()`)!
        const cCg2 = await cRouter.open(r2.repo);
        const cStore2 = unwrapPgGraphStore(cCg2);
        expect((cStore2 as unknown as { pool: Pool }).pool).toBe(sharedPool);

        // Evicted LRU store handle (`cStore0`) is closed and rejects subsequent queries:
        await expect(cStore0.getNodeAndEdgeCount()).rejects.toThrow(/is closed/);

        // Surviving 2 handles (`cCg1`, `cCg2`) + shared `pg.Pool` remain 100% healthy!
        expect((sharedPool as unknown as { ended?: boolean }).ended).not.toBe(true);
        expect(getActivePostgresPoolCount()).toBe(1);
        expect((await cStore1.getNodeAndEdgeCount()).nodes).toBeGreaterThan(0);
        expect((await cStore2.getNodeAndEdgeCount()).nodes).toBeGreaterThan(0);
        expect((await cCg1.getStats()).nodeCount).toBeGreaterThan(0);
        expect((await cCg2.getStats()).nodeCount).toBeGreaterThan(0);
      } finally {
        ceilingRouter?.closeAll();
        if (savedCeiling === undefined) delete process.env.SPANNERCG_REPO_HANDLE_CEILING;
        else process.env.SPANNERCG_REPO_HANDLE_CEILING = savedCeiling;
        vi.resetModules();
      }

      // 5. Refresh-driven handle replacement (`updated_at` bump) + `closeAll()` also
      //    keep the shared `pg.Pool` healthy for all remaining and re-opened repos!
      const oldInvCg = routerCgs[1]!;
      const oldInvStore = unwrapPgGraphStore(oldInvCg);
      await directRegB.ensureRepo(REMOTE.repoId, { graphDatabase: REMOTE.db });
      await router!.listRepos(true);
      const refreshedInv = await router!.resolve(REMOTE.repoId);
      expect(refreshedInv.ok).toBe(true);
      if (refreshedInv.ok) {
        const newInvCg = await router!.open(refreshedInv.repo);
        expect(newInvCg).not.toBe(oldInvCg);
        await expect(oldInvStore.getNodeAndEdgeCount()).rejects.toThrow(/is closed/);
        expect((await newInvCg.getStats()).nodeCount).toBeGreaterThan(0);
      }

      expect((sharedPool as unknown as { ended?: boolean }).ended).not.toBe(true);
      expect(getActivePostgresPoolCount()).toBe(1);

      const postEvictInv = await handler!.execute('spannercg_explore', {
        query: REMOTE.flowQuery,
        repo: REMOTE.repoId,
      });
      const postEvictGw = await handler!.execute('spannercg_explore', {
        query: REMOTE2.flowQuery,
        repo: REMOTE2.repoId,
      });
      expect(postEvictInv.isError).toBeUndefined();
      expect(postEvictGw.isError).toBeUndefined();
      for (const sym of REMOTE.ownSymbols) expect(postEvictInv.content[0]!.text).toContain(sym);
      for (const sym of REMOTE2.ownSymbols) expect(postEvictGw.content[0]!.text).toContain(sym);
      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      for (const g of directGraphs) {
        await g.close().catch(() => undefined);
      }
      await directRegA.close().catch(() => undefined);
      await directRegB.close().catch(() => undefined);
    }
  }, 120_000);
});

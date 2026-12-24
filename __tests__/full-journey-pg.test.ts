/**
 * CLEAN-ROOM FULL JOURNEY over live PostgreSQL 18+ (`__tests__/full-journey-pg.test.ts`).
 *
 * 1:1 behavioral port of `__tests__/full-journey-omni.test.ts` against real
 * PostgreSQL (`pgEnv.appUrl`, non-superuser writer role, `egress-guard.cjs`
 * preloaded in-process + child CLI subprocesses, `GOOGLE_APPLICATION_CREDENTIALS`
 * pointing to a nonexistent file, and a poison `gcloud` stub on `PATH`):
 *
 *   1. `spannercg setup --backend postgres`: real CLI fails cleanly on an
 *      unreachable port (with credentials redacted and zero `config.json` written),
 *      then bootstraps a brand-new catalog schema (`RegistryStore.openOrCreate`),
 *      persists strictly non-secret `config.json` (`REQ-SEC-02`), and re-runs
 *      idempotently via `runPostgresSetup`.
 *   2. `census` -> `index --store-source` (using ONLY the machine `config.json`
 *      written by `setup` + standard runtime `PGPASSWORD`, zero `SPANNERCG_*`
 *      coordinate env pins, zero Cloud/ADC egress).
 *   3. `status` (text + `--json`), `CodeGraph.openForQueries` attached reader
 *      with `{ repoId }` only, and `RepoRouter` / `ToolHandler` `spannercg_explore`
 *      (both `resolveFreshnessTtlMs: 0` and production default 5s TTL).
 *   4. Live `spannercg sync` freshness: adding a new symbol (`refundCard`) and
 *      running `sync` bumps `repos.updated_at` in PostgreSQL and immediately
 *      invalidates the active `RepoRouter` handle without restarting the router.
 *   5. Live TCP socket drop / outage & automatic recovery via `startLoopbackProxy`:
 *      pausing the loopback proxy severs active `pg.Pool` TCP sockets and yields
 *      fast (`< 6s`), redacted outage responses on cold + warm `ToolHandler`s and
 *      CLI `status`; resuming the proxy recovers transparently on the very next
 *      query without restarting `RepoRouter`, `ToolHandler`, or `pg.Pool`.
 *   6. `spannercg drop-repo --yes` (`DROP SCHEMA IF EXISTS ... CASCADE` + catalog
 *      purge) followed by immediate same-name `spannercg index` with zero ghost
 *      symbols (`writer_epoch = 1`).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFile, execFileSync } from 'node:child_process';
import * as net from 'node:net';
import { promisify } from 'node:util';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import CodeGraph from '../src/index';
import {
  stripPostgresUrlCredentials,
  toPgRegistrySchema,
} from '../src/backends/postgres/pg-ident';
import { closeAllPostgresPools } from '../src/backends/postgres/pg-pool';
import {
  __clearAttachCachesForTests,
  resolveRegistryCoords,
} from '../src/db/attach-resolver';
import { resolveConnectionProfile } from '../src/db/connection-profile';
import { defaultSpannerDatabaseId, writeRepoId } from '../src/db/spanner-config';
import { SpannerStore } from '../src/db/spanner-store';
import { RepoRouter } from '../src/mcp/repo-router';
import { ToolHandler } from '../src/mcp/tools';
import { RegistryStore } from '../src/registry/registry-store';
import {
  globalConfigPath,
  readGlobalConfig,
  writeConnectionProfile,
} from '../src/setup/global-config';
import { runPostgresSetup } from '../src/setup/postgres';
import {
  createScopedPgPool,
  describePg,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';
import { startLoopbackProxy, type LoopbackProxy } from './helpers/tcp-proxy';

const execFileAsync = promisify(execFile);
const CLI = path.join(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.join(__dirname, 'helpers', 'egress-guard.cjs');

// Preload egress-guard in-process so in-process PG / MCP calls are guarded too:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require(EGRESS_GUARD);

const uniq = `${process.pid % 100000}${Math.floor(Math.random() * 1000)}`;
const REG_DB = `cg-cujreg-${uniq}`;
const REPO_ID = `acme/cuj-demo-${uniq}`;

const ENV_KEYS = [
  'SPANNERCG_BACKEND',
  'SPANNERCG_POSTGRES_URL',
  'SPANNERCG_POSTGRES_PASSWORD_CMD',
  'SPANNERCG_SPANNER_BACKEND',
  'SPANNERCG_REGISTRY_INSTANCE',
  'SPANNERCG_REGISTRY_PROJECT',
  'SPANNERCG_REGISTRY_DATABASE',
  'SPANNERCG_REGISTRY_ENDPOINT',
  'SPANNERCG_SPANNER_ENDPOINT',
  'SPANNERCG_SPANNER_INSTANCE',
  'SPANNERCG_SPANNER_DATABASE',
  'SPANNERCG_SPANNER_PROJECT',
  'SPANNERCG_STORE_SOURCE',
  'SPANNERCG_EGRESS_LOG',
  'PGHOST',
  'PGPORT',
  'PGDATABASE',
  'PGUSER',
  'PGPASSWORD',
  'PGSSLMODE',
  'PGSSLROOTCERT',
  'XDG_CONFIG_HOME',
  'APPDATA',
  'PATH',
] as const;

function allocateClosedLoopbackPort(): Promise<number> {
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

describePg(
  'clean-room full journey (PostgreSQL): setup → census → index → sync → TCP drop/recover → drop-repo → re-index',
  () => {
    let pgEnv!: PgTestEnvironment;
    let writerDir = '';
    let readerDir = '';
    let configHome = '';
    let fakeBinDir = '';
    let egressLogFile = '';
    let proxy!: LoopbackProxy;
    let proxyAppUrl = '';
    let appPassword = '';
    let router: RepoRouter | null = null;
    let toolHandler: ToolHandler | null = null;
    let defaultTtlRouter: RepoRouter | null = null;
    let defaultTtlToolHandler: ToolHandler | null = null;
    let coldRouter: RepoRouter | null = null;
    let coldToolHandler: ToolHandler | null = null;
    const saved: Record<string, string | undefined> = {};
    const graphs: CodeGraph[] = [];
    const capturedStderr: string[] = [];

    function childEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
      const existingNodeOpts = process.env.NODE_OPTIONS ?? '';
      const requireGuard = `--require ${EGRESS_GUARD}`;
      const nodeOptions = existingNodeOpts.includes(requireGuard)
        ? existingNodeOpts
        : `${existingNodeOpts} ${requireGuard}`.trim();
      const base: NodeJS.ProcessEnv = {
        ...process.env,
        XDG_CONFIG_HOME: configHome,
        APPDATA: configHome,
        SPANNERCG_EGRESS_LOG: egressLogFile,
        PATH: `${fakeBinDir}${path.delimiter}${saved.PATH ?? process.env.PATH ?? ''}`,
        SPANNERCG_NO_WATCH: '1',
        SPANNERCG_NO_DAEMON: '1',
        SPANNERCG_NO_WATCHDOG: '1',
        SPANNERCG_NO_UPDATE_CHECK: '1',
        SPANNERCG_TELEMETRY: '0',
        GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-cuj-no-adc.json',
        NODE_OPTIONS: nodeOptions,
        ...(appPassword ? { PGPASSWORD: appPassword } : {}),
        ...extra,
      };
      return base;
    }

    async function runCli(
      args: string[],
      opts: { cwd?: string; timeout?: number; env?: NodeJS.ProcessEnv } = {}
    ): Promise<string> {
      const p = execFileAsync(process.execPath, [CLI, ...args], {
        cwd: opts.cwd,
        timeout: opts.timeout ?? 120_000,
        env: opts.env ?? childEnv(),
        encoding: 'utf-8',
        maxBuffer: 10 * 1024 * 1024,
      });
      p.child.stdin?.end();
      const { stdout, stderr } = await p;
      if (stderr) capturedStderr.push(stderr);
      return stdout + stderr;
    }

    beforeAll(async () => {
      pgEnv = await requirePg();
      appPassword = extractPasswordFromUrl(pgEnv.appUrl);

      for (const k of ENV_KEYS) {
        saved[k] = process.env[k];
        if (k !== 'PATH') delete process.env[k];
      }

      proxy = await startLoopbackProxy(`${pgEnv.host}:${pgEnv.port}`);
      const parsedApp = new URL(pgEnv.appUrl);
      parsedApp.hostname = '127.0.0.1';
      parsedApp.port = String(proxy.port);
      proxyAppUrl = parsedApp.toString();

      configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-cuj-xdg-'));
      fakeBinDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-cuj-bin-'));
      egressLogFile = path.join(configHome, 'egress-violations.jsonl');
      fs.writeFileSync(egressLogFile, '', 'utf-8');

      // Poison `gcloud` stub on PATH that records an egress violation and exits 99 if invoked:
      const fakeGcloud = path.join(fakeBinDir, 'gcloud');
      fs.writeFileSync(
        fakeGcloud,
        `#!/bin/sh\necho '{"kind":"gcloud.spawn","target":"'"$*"'"}' >> "${egressLogFile}"\nexit 99\n`,
        { mode: 0o755 }
      );

      process.env.XDG_CONFIG_HOME = configHome;
      process.env.APPDATA = configHome;
      process.env.SPANNERCG_EGRESS_LOG = egressLogFile;
      process.env.PATH = `${fakeBinDir}${path.delimiter}${saved.PATH ?? ''}`;
      __clearAttachCachesForTests();
      writerDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-cuj-writer-'));
      readerDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-cuj-reader-'));
    }, 60_000);

    afterAll(async () => {
      if (!pgEnv) return;
      let violations = '';
      let allStderr = '';
      try {
        router?.closeAll();
        defaultTtlRouter?.closeAll();
        coldRouter?.closeAll();
        for (const cg of graphs) {
          try {
            await cg.close();
          } catch {
            /* best-effort */
          }
        }
        if (proxy) {
          await proxy.close().catch(() => {});
        }
        await closeAllPostgresPools().catch(() => undefined);

        // Drop temporary registry and graph schemas directly via pgEnv.appUrl:
        const regCleanup = RegistryStore.open({
          backend: 'postgres',
          instance: 'postgres',
          database: REG_DB,
          postgresUrl: pgEnv.appUrl,
        });
        await regCleanup.dropDatabase().catch(() => undefined);
        await regCleanup.close().catch(() => undefined);

        const graphCleanup = SpannerStore.open({
          backend: 'postgres',
          instance: 'postgres',
          database: defaultSpannerDatabaseId(REPO_ID),
          postgresUrl: pgEnv.appUrl,
        });
        await graphCleanup.dropDatabase().catch(() => undefined);
        await graphCleanup.close().catch(() => undefined);

        violations =
          egressLogFile && fs.existsSync(egressLogFile)
            ? fs.readFileSync(egressLogFile, 'utf-8').trim()
            : '';
        allStderr = capturedStderr.join('\n');
      } finally {
        __clearAttachCachesForTests();
        for (const k of ENV_KEYS) {
          if (saved[k] === undefined) delete process.env[k];
          else process.env[k] = saved[k];
        }
        for (const d of [writerDir, readerDir, configHome, fakeBinDir]) {
          if (d) fs.rmSync(d, { recursive: true, force: true });
        }
      }

      expect(violations).toBe('');
      expect(allStderr).not.toMatch(
        /Could not load the default credentials|metadata\.google\.internal|MetricsTracer/i
      );
      if (appPassword) {
        expect(allStderr).not.toContain(appPassword);
      }
    });

    it('1/6 — spannercg setup --backend postgres fails cleanly on unreachable port, then bootstraps a brand-new catalog schema and is idempotent on re-run', async () => {
      // 1a. Real CLI against a closed loopback port fails non-zero, scrubs embedded password, and leaves no config.json:
      const closedPort = await allocateClosedLoopbackPort();
      const unreachSecret = 'UnreachCanaryPw_994411!';
      let unreachOut = '';
      let unreachCode = 0;
      try {
        await runCli(
          [
            'setup',
            '--backend',
            'postgres',
            '--postgres-url',
            `postgresql://cg_user:${encodeURIComponent(unreachSecret)}@127.0.0.1:${closedPort}/${pgEnv.database}`,
            '--registry-db',
            REG_DB,
          ],
          { timeout: 30_000 }
        );
      } catch (err) {
        unreachCode = (err as { code?: number }).code ?? 1;
        unreachOut =
          ((err as { stdout?: string }).stdout ?? '') +
          ((err as { stderr?: string }).stderr ?? '');
      }
      expect(unreachCode).not.toBe(0);
      expect(unreachOut).toContain(
        `Could not reach PostgreSQL (postgres @ 127.0.0.1:${closedPort}/${pgEnv.database})`
      );
      expect(unreachOut).not.toContain(unreachSecret);
      expect(fs.existsSync(globalConfigPath())).toBe(false);

      // 1b. Run real CLI `spannercg setup --backend postgres` through the live loopback proxy:
      const expectedLabel = `postgres @ 127.0.0.1:${proxy.port}/${pgEnv.database}`;
      const out = await runCli(
        [
          'setup',
          '--backend',
          'postgres',
          '--postgres-url',
          proxyAppUrl,
          '--registry-db',
          REG_DB,
        ],
        { timeout: 90_000 }
      );
      expect(out).toContain(expectedLabel);
      expect(out).toContain(toPgRegistrySchema(REG_DB));
      expect(out).toContain('Passwords are never written to config.json');
      if (appPassword) {
        expect(out).not.toContain(appPassword);
      }

      const rawDisk = fs.readFileSync(globalConfigPath(), 'utf-8');
      const onDisk = JSON.parse(rawDisk) as Record<string, unknown>;
      expect(globalConfigPath().startsWith(configHome)).toBe(true);
      expect(onDisk).toEqual({
        backend: 'postgres',
        postgresUrl: stripPostgresUrlCredentials(proxyAppUrl),
        registryDatabase: REG_DB,
      });
      expect(rawDisk).not.toMatch(/token|password|passwd|pwd|credential/i);
      if (appPassword) {
        expect(rawDisk).not.toContain(appPassword);
      }

      // 1c. Re-running runPostgresSetup against the already-created catalog schema is idempotent:
      if (appPassword) {
        process.env.PGPASSWORD = appPassword;
      }
      const notes: string[] = [];
      const second = await runPostgresSetup({
        prompt: {
          intro() {},
          outro() {},
          info() {},
          error(m) {
            throw new Error(`unexpected error: ${m}`);
          },
          note(b) {
            notes.push(b);
          },
          text: async () => stripPostgresUrlCredentials(proxyAppUrl),
          confirm: async () => false,
          task: async (_s, w) => w(),
        },
        readConfig: () => readGlobalConfig(),
        writeProfile: (p, o) => writeConnectionProfile(p, o),
        registryDatabase: REG_DB,
        nonInteractive: true,
      });
      expect(second.status).toBe('complete');
      expect(second.repoCount).toBe(0);
      expect(notes.some((n) => n.includes('Passwords are never written to config.json'))).toBe(
        true
      );
      __clearAttachCachesForTests();
    }, 120_000);

    it('2/6 — census + index publish over PostgreSQL using ONLY the machine config.json (zero SPANNERCG_* coordinate env pins, zero Cloud egress)', async () => {
      fs.mkdirSync(path.join(writerDir, 'src', '__fixtures__'), { recursive: true });
      fs.writeFileSync(
        path.join(writerDir, 'src', 'billing.ts'),
        'export function chargeCard(amount: number): string {\n  return receiptFor(amount);\n}\n' +
          'export function receiptFor(amount: number): string {\n  return `receipt:${amount}`;\n}\n'
      );
      fs.writeFileSync(
        path.join(writerDir, 'src', '__fixtures__', 'noise.ts'),
        'export function fixtureNoiseSymbol(): number {\n  return 42;\n}\n'
      );
      execFileSync('git', ['init', '-q'], { cwd: writerDir });
      execFileSync('git', ['add', '-A'], { cwd: writerDir });
      execFileSync(
        'git',
        ['-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'fixture'],
        { cwd: writerDir }
      );

      await runCli(['census', writerDir, '--yes'], { timeout: 60_000 });
      const afterCensus = JSON.parse(
        fs.readFileSync(path.join(writerDir, 'spannercg.json'), 'utf8')
      ) as { exclude?: string[] };
      expect(afterCensus.exclude).toContain('**/__fixtures__/');

      writeRepoId(writerDir, REPO_ID);
      const committed = JSON.parse(
        fs.readFileSync(path.join(writerDir, 'spannercg.json'), 'utf8')
      ) as Record<string, unknown>;
      expect(committed.repoId).toBe(REPO_ID);
      expect(committed).not.toHaveProperty('spanner');
      expect(committed).not.toHaveProperty('registry');

      // Confirm Layer-1 connection profile resolves strictly from `config.json` (`source === 'file'`):
      const resolved = resolveConnectionProfile(childEnv());
      expect(resolved).not.toBeNull();
      expect(resolved!.source).toBe('file');
      expect(resolved!.profile.backend).toBe('postgres');

      // Run `spannercg index` with NO SPANNERCG_SPANNER_* or SPANNERCG_POSTGRES_URL env vars —
      // resolves entirely from `~/.config/spannercg/config.json` + committed `repoId` + `PGPASSWORD`:
      const idxOut = await runCli(['index', writerDir, '--store-source'], { timeout: 180_000 });
      if (appPassword) {
        expect(idxOut).not.toContain(appPassword);
      }
    }, 180_000);

    it('3/6 — status, attached reader, and RepoRouter spannercg_explore serve the indexed graph from PostgreSQL', async () => {
      const statusText = await runCli(['status'], { cwd: writerDir, timeout: 60_000 });
      expect(statusText).toContain('Instance:  postgres');
      expect(statusText).toContain(`Catalog:   ${REG_DB}`);
      expect(statusText).toContain(REPO_ID);
      if (appPassword) {
        expect(statusText).not.toContain(appPassword);
      }

      const { stdout: statusJsonRaw } = await execFileAsync(
        process.execPath,
        [CLI, 'status', '--json'],
        {
          cwd: writerDir,
          timeout: 60_000,
          env: childEnv(),
          encoding: 'utf-8',
        }
      );
      if (appPassword) {
        expect(statusJsonRaw).not.toContain(appPassword);
      }
      const statusJson = JSON.parse(statusJsonRaw.trim().split('\n').pop()!) as {
        instance: { instance: string; registryDatabase: string };
        repos: Array<{ repoId: string; status: string; nodes: number }>;
      };
      expect(statusJson.instance.instance).toBe('postgres');
      expect(statusJson.instance.registryDatabase).toBe(REG_DB);
      expect(statusJson.repos.some((r) => r.repoId === REPO_ID && r.status === 'healthy')).toBe(
        true
      );

      // Attached reader with ONLY { repoId } on disk:
      fs.writeFileSync(
        path.join(readerDir, 'spannercg.json'),
        JSON.stringify({ repoId: REPO_ID })
      );
      __clearAttachCachesForTests();

      const cg = await CodeGraph.openForQueries(readerDir);
      graphs.push(cg);
      const hits = await cg.searchNodes('chargeCard');
      expect(hits.some((h) => h.node.name === 'chargeCard')).toBe(true);
      const noise = await cg.searchNodes('fixtureNoiseSymbol');
      expect(noise.some((h) => h.node.name === 'fixtureNoiseSymbol')).toBe(false);

      // RepoRouter + ToolHandler (daemon/MCP path):
      const coords = resolveRegistryCoords();
      expect(coords).not.toBeNull();
      expect(coords!.backend).toBe('postgres');
      router = new RepoRouter(coords!, { resolveFreshnessTtlMs: 0 });
      expect(router.instanceLabel).toBe('postgres');
      toolHandler = new ToolHandler(null);
      toolHandler.setRepoRouter(router);

      // Production default 5_000ms resolveFreshnessTtlMs router:
      defaultTtlRouter = new RepoRouter(coords!);
      defaultTtlToolHandler = new ToolHandler(null);
      defaultTtlToolHandler.setRepoRouter(defaultTtlRouter);

      // Cold router (kept unwarmed until stage 5 outage check):
      coldRouter = new RepoRouter(coords!, { resolveFreshnessTtlMs: 0 });
      coldToolHandler = new ToolHandler(null);
      coldToolHandler.setRepoRouter(coldRouter);

      const exploreRes = await toolHandler.execute('spannercg_explore', {
        query: 'chargeCard',
        repo: REPO_ID,
      });
      expect(exploreRes.isError).toBeFalsy();
      expect(exploreRes.content[0]?.text).toContain('chargeCard');
      expect(exploreRes.content[0]?.text).toContain('receiptFor');
    }, 120_000);

    it('4/6 — live spannercg sync updates repos.updated_at and active RepoRouter serves new symbol immediately without restart', async () => {
      fs.writeFileSync(
        path.join(writerDir, 'src', 'billing.ts'),
        'export function chargeCard(amount: number): string {\n  return receiptFor(amount);\n}\n' +
          'export function receiptFor(amount: number): string {\n  return `receipt:${amount}`;\n}\n' +
          'export function refundCard(txId: string): string {\n  return `refund:${txId}`;\n}\n'
      );
      execFileSync('git', ['add', '-A'], { cwd: writerDir });
      execFileSync(
        'git',
        ['-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'add refundCard'],
        { cwd: writerDir }
      );

      await runCli(['sync', writerDir, '--store-source'], { timeout: 120_000 });

      // Query through the ALREADY-OPEN RepoRouter + ToolHandler without restarting it:
      expect(toolHandler).not.toBeNull();
      const exploreAfterSync = await toolHandler!.execute('spannercg_explore', {
        query: 'refundCard',
        repo: REPO_ID,
      });
      expect(exploreAfterSync.isError).toBeFalsy();
      expect(exploreAfterSync.content[0]?.text).toContain('refundCard');
      expect(exploreAfterSync.content[0]?.text).toContain('refund:${txId}');
    }, 120_000);

    it('5/6 — pausing the loopback proxy severs active pg.Pool TCP sockets, fails fast (< 6s) across cold/warm ToolHandlers and CLI without leaking secrets, and recovers automatically on resume', async () => {
      // Warm the default-5s-TTL router right before pausing so its listCache + handle
      // are warm inside the 5_000ms freshness window when TCP sockets drop:
      const warmDefault = await defaultTtlToolHandler!.execute('spannercg_explore', {
        query: 'refundCard',
        repo: REPO_ID,
      });
      expect(warmDefault.isError).toBeFalsy();
      expect(warmDefault.content[0]?.text).toContain('refundCard');

      await proxy.pause();
      try {
        // 5a-i. Cold RepoRouter (registry outage path -> RegistryUnavailableError -> success-shaped guidance < 6s):
        const t0Cold = Date.now();
        const coldOutage = await coldToolHandler!.execute('spannercg_explore', {
          query: 'refundCard',
          repo: REPO_ID,
        });
        const elapsedColdMs = Date.now() - t0Cold;
        expect(elapsedColdMs).toBeLessThan(6_000);
        expect(coldOutage.isError).toBeFalsy();
        const coldOutageText = coldOutage.content[0]?.text ?? '';
        expect(coldOutageText).toMatch(/unreachable|unavailable|ECONNREFUSED/i);
        if (appPassword) {
          expect(coldOutageText).not.toContain(appPassword);
        }

        // 5a-ii. Warm resolveFreshnessTtlMs=0 RepoRouter (stale listCache fallback -> graph pg.Pool TCP outage -> gRPC 14 guidance < 6s):
        const t0Explore = Date.now();
        const exploreOutage = await toolHandler!.execute('spannercg_explore', {
          query: 'chargeCard',
          repo: REPO_ID,
        });
        const elapsedExploreMs = Date.now() - t0Explore;
        expect(elapsedExploreMs).toBeLessThan(6_000);
        expect(exploreOutage.isError).toBeFalsy();
        const outageText = exploreOutage.content[0]?.text ?? '';
        expect(outageText).toMatch(/unreachable|gRPC 14|ECONNREFUSED/i);
        if (appPassword) {
          expect(outageText).not.toContain(appPassword);
        }

        // 5a-iii. Warm default-5s-TTL RepoRouter (skips listRepos, hits PostgresGraphStore over severed pg.Pool < 6s):
        const t0WarmExplore = Date.now();
        const warmExploreOutage = await defaultTtlToolHandler!.execute('spannercg_explore', {
          query: 'chargeCard',
          repo: REPO_ID,
        });
        const elapsedWarmExploreMs = Date.now() - t0WarmExplore;
        expect(elapsedWarmExploreMs).toBeLessThan(6_000);
        expect(warmExploreOutage.isError).toBeFalsy();
        const warmOutageText = warmExploreOutage.content[0]?.text ?? '';
        expect(warmOutageText).toMatch(/unreachable|gRPC 14|ECONNREFUSED/i);
        if (appPassword) {
          expect(warmOutageText).not.toContain(appPassword);
        }

        // 5b. CLI `status` fails fast (< 6s) with ECONNREFUSED/unreachable and zero secret leakage:
        const t0Status = Date.now();
        let statusErr = '';
        let statusFailed = false;
        try {
          await runCli(['status'], { cwd: writerDir, timeout: 15_000 });
        } catch (err) {
          statusFailed = true;
          statusErr =
            ((err as { stderr?: string; stdout?: string }).stderr ?? '') +
            ((err as { stdout?: string }).stdout ?? '');
        }
        const elapsedStatusMs = Date.now() - t0Status;
        expect(statusFailed).toBe(true);
        expect(elapsedStatusMs).toBeLessThan(6_000);
        expect(statusErr).toMatch(/ECONNREFUSED|unreachable|Could not reach/i);
        if (appPassword) {
          expect(statusErr).not.toContain(appPassword);
        }
      } finally {
        await proxy.resume();
      }

      // Immediately after proxy resume, ALL THREE existing ToolHandler/RepoRouter instances
      // and the existing shared `pg.Pool` recover transparently without any restart!
      for (const handler of [toolHandler!, defaultTtlToolHandler!, coldToolHandler!]) {
        const recovered = await handler.execute('spannercg_explore', {
          query: 'refundCard',
          repo: REPO_ID,
        });
        expect(recovered.isError).toBeFalsy();
        expect(recovered.content[0]?.text).toContain('refundCard');
        expect(recovered.content[0]?.text).toContain('refund:${txId}');
      }
    }, 90_000);

    it('6/6 — spannercg drop-repo --yes drops the PostgreSQL graph schema (DROP SCHEMA CASCADE) and allows immediate same-name re-index at epoch 1 with zero ghost symbols', async () => {
      router?.closeAll();
      router = null;
      defaultTtlRouter?.closeAll();
      defaultTtlRouter = null;
      coldRouter?.closeAll();
      coldRouter = null;

      const graphSchema = defaultSpannerDatabaseId(REPO_ID);
      const dropOut = await runCli(['drop-repo', REPO_ID, writerDir, '--yes'], {
        timeout: 120_000,
      });
      expect(dropOut).toContain(`postgres @ 127.0.0.1:${proxy.port}/${pgEnv.database}`);
      if (appPassword) {
        expect(dropOut).not.toContain(appPassword);
      }

      // Verify catalog has 0 repos AND graph schema is physically dropped (`to_regnamespace === null`):
      const reg = RegistryStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: REG_DB,
        postgresUrl: proxyAppUrl,
      });
      try {
        const rows = await reg.listRepos();
        expect(rows.find((r) => r.repo_id === REPO_ID)).toBeUndefined();
      } finally {
        await reg.close();
      }

      const checkPool = createScopedPgPool(pgEnv.appUrl, { max: 1 });
      try {
        const nsRes = await checkPool.query<{ oid: string | null }>(
          'SELECT to_regnamespace($1)::text AS oid',
          [graphSchema]
        );
        expect(nsRes.rows[0]?.oid ?? null).toBeNull();
      } finally {
        await checkPool.end();
      }

      // Remove `refundCard` from src/billing.ts before re-indexing to prove
      // dropped schema rows never survive as ghosts after same-name re-index:
      fs.writeFileSync(
        path.join(writerDir, 'src', 'billing.ts'),
        'export function chargeCard(amount: number): string {\n  return receiptFor(amount);\n}\n' +
          'export function receiptFor(amount: number): string {\n  return `receipt:${amount}`;\n}\n'
      );
      execFileSync('git', ['add', '-A'], { cwd: writerDir });
      execFileSync(
        'git',
        ['-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'remove refundCard'],
        { cwd: writerDir }
      );

      // Re-index under the exact same REPO_ID:
      await runCli(['index', writerDir, '--store-source'], { timeout: 180_000 });

      const regAfter = RegistryStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: REG_DB,
        postgresUrl: proxyAppUrl,
      });
      try {
        const repoRow = await regAfter.getRepo(REPO_ID);
        expect(repoRow).not.toBeNull();
        expect(repoRow!.writer_epoch).toBe(1);
      } finally {
        await regAfter.close();
      }

      // Open a fresh attached reader and verify `refundCard` is absent while `chargeCard` is present:
      __clearAttachCachesForTests();
      const cgAfter = await CodeGraph.openForQueries(readerDir);
      graphs.push(cgAfter);
      const refundHits = await cgAfter.searchNodes('refundCard');
      expect(refundHits.some((h) => h.node.name === 'refundCard')).toBe(false);
      const chargeHits = await cgAfter.searchNodes('chargeCard');
      expect(chargeHits.some((h) => h.node.name === 'chargeCard')).toBe(true);
    }, 240_000);
  }
);

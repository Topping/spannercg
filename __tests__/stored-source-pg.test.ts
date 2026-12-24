/**
 * PostgreSQL Parity Port of `__tests__/stored-source-omni.test.ts`
 * (`__tests__/stored-source-pg.test.ts`).
 *
 * Verifies `--store-source` (`file_contents`) over a LIVE PostgreSQL 18+ server
 * under the non-superuser `pgEnv.appUrl` role with `egress-guard.cjs` enforced
 * in-process and across all child CLI runs:
 *   1. Committed `spannercg.json` carries ONLY `{ repoId }` (zero coordinates).
 *   2. `index --store-source` stores file bodies byte-identically in PostgreSQL
 *      `file_contents`, returning only files that possess a stored body.
 *   3. Checkout-free remote consumer (`CodeGraph.openForQueries` + `SourceProvider`
 *      + MCP `ToolHandler` resolving through PostgreSQL `RegistryStore` with no
 *      `SPANNERCG_SPANNER_DATABASE` pin and zero local files) reads full bodies
 *      (`freshness === 'as-built'`), while drifted local files serve the stored
 *      index-consistent body (`freshness === 'drifted'`, `rangesTrustworthy === true`).
 *   4. Incremental `sync --store-source` updates modified bodies, adds new bodies,
 *      and cascades deleted files out of PostgreSQL `file_contents` (`ON DELETE CASCADE`).
 *   5. Default `index` (without `--store-source`) stores symbols only (`file_contents` empty).
 *   6. Secret & sensitive-file redaction (#383): `.env` secrets are excluded from
 *      `files` / `file_contents`, and Spring/YAML/properties config keys indexed
 *      with `--store-source` never leak secret values through node metadata,
 *      `spannercg_explore`, or `spannercg_node` (`includeCode` / bare-name / file-view).
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { quotePgSchema } from '../src/backends/postgres/pg-ident';
import { closeAllPostgresPools } from '../src/backends/postgres/pg-pool';
import { __clearAttachCachesForTests } from '../src/db/attach-resolver';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { ToolHandler } from '../src/mcp/tools';
import { RegistryStore } from '../src/registry/registry-store';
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

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

const RUN = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
const GRAPH_DB = `cg-storesrc-${RUN}`;
const REG_DB = `reg-storesrc-${RUN}`;
const REPO = `acme/storesrc-${RUN}`;

const LIB =
  "export function fetchUser(id: string): string {\n  return decorate(id);\n}\nexport function decorate(s: string): string {\n  return validate(s) + '!';\n}\nexport function validate(s: string): string {\n  return s.trim();\n}\n";
const DOOMED = "export function legacyHelper(): string {\n  return 'legacy-v1';\n}\n";
const LIB_V2 =
  "export function fetchUser(id: string): string {\n  return decorate(id) + ':v2';\n}\nexport function decorate(s: string): string {\n  return s.trim() + '!';\n}\n";
const ADDED = "export function auditUser(id: string): string {\n  return `audit:${id}`;\n}\n";

const ENV_KEYS = [
  'SPANNERCG_BACKEND',
  'SPANNERCG_POSTGRES_URL',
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
  'GOOGLE_APPLICATION_CREDENTIALS',
  'XDG_CONFIG_HOME',
  'APPDATA',
] as const;

let pgEnv!: PgTestEnvironment;
let dir = '';
let xdgHome = '';
let egressLog = '';
const saved: Record<string, string | undefined> = {};
const createdGraphSchemas = new Set<string>();

function pgGraphConfig(database: string): SpannerStoreOptions {
  createdGraphSchemas.add(database);
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  };
}

function childWriterEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const existingNodeOpts = process.env.NODE_OPTIONS ? `${process.env.NODE_OPTIONS} ` : '';
  return {
    ...process.env,
    GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-no-adc.json',
    SPANNERCG_NO_DAEMON: '1',
    SPANNERCG_NO_WATCHDOG: '1',
    SPANNERCG_WASM_RELAUNCHED: '1',
    SPANNERCG_TELEMETRY: '0',
    ...(isLoopback(pgEnv.host)
      ? {
          NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
          SPANNERCG_EGRESS_LOG: egressLog,
        }
      : {}),
    ...extra,
  };
}

describePg('stored source bodies over live PostgreSQL', () => {
  beforeAll(async () => {
    pgEnv = await requirePg();

    for (const k of ENV_KEYS) {
      saved[k] = process.env[k];
      delete process.env[k];
    }
    xdgHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-storesrc-pg-xdg-'));
    egressLog = path.join(xdgHome, 'egress-violations.jsonl');
    process.env.XDG_CONFIG_HOME = xdgHome;
    process.env.APPDATA = xdgHome;
    process.env.GOOGLE_APPLICATION_CREDENTIALS = '/nonexistent/spannercg-pg-no-adc.json';
    __clearAttachCachesForTests();

    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-storesrc-pg-'));
    fs.writeFileSync(path.join(dir, 'lib.ts'), LIB);
    fs.writeFileSync(path.join(dir, 'doomed.ts'), DOOMED);
    // Committed spannercg.json carries ONLY identity — zero coordinates.
    fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId: REPO }));
    const git = (...a: string[]) => execFileSync('git', a, { cwd: dir, stdio: 'pipe' });
    git('init', '-q');
    git('add', '-A');
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init');

    createdGraphSchemas.add(GRAPH_DB);
    try {
      execFileSync(process.execPath, [CLI, 'index', '--quiet', '--store-source'], {
        cwd: dir,
        env: childWriterEnv({
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_SPANNER_DATABASE: GRAPH_DB,
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
          SPANNERCG_REGISTRY_DATABASE: REG_DB,
          SPANNERCG_REGISTRY_REPO_ID: REPO,
        }),
        stdio: 'pipe',
        timeout: 90_000,
      });
    } catch (err) {
      const e = err as { stdout?: Buffer; stderr?: Buffer; message?: string };
      throw new Error(
        `writer index failed: ${String(e.message)}\n--- stdout ---\n${String(e.stdout)}\n--- stderr ---\n${String(e.stderr)}`
      );
    }

    // Reader phases resolve per-repo THROUGH THE REGISTRY: Layer-1 Postgres profile +
    // registryDatabase in process env, and deliberately NO SPANNERCG_SPANNER_DATABASE pin!
    process.env.SPANNERCG_SPANNER_BACKEND = 'postgres';
    process.env.SPANNERCG_POSTGRES_URL = pgEnv.appUrl;
    process.env.SPANNERCG_REGISTRY_DATABASE = REG_DB;
    __clearAttachCachesForTests();
  }, 120_000);

  afterAll(async () => {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    __clearAttachCachesForTests();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
    if (xdgHome) fs.rmSync(xdgHome, { recursive: true, force: true });
    if (!pgEnv) return;

    for (const schema of createdGraphSchemas) {
      const st = SpannerStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: schema,
        postgresUrl: pgEnv.appUrl,
      });
      await st.dropDatabase().catch(() => undefined);
      await st.close().catch(() => undefined);
    }
    const regCleanup = RegistryStore.open({
      backend: 'postgres',
      instance: 'postgres',
      database: REG_DB,
      postgresUrl: pgEnv.appUrl,
    });
    await regCleanup.dropDatabase().catch(() => undefined);
    await regCleanup.close().catch(() => undefined);

    await closeAllPostgresPools();
    await pgEnv.stop();
  }, 60_000);

  it('the committed spannercg.json still carries only identity — coordinates never touch the repo', () => {
    const parsed = JSON.parse(fs.readFileSync(path.join(dir, 'spannercg.json'), 'utf8')) as Record<
      string,
      unknown
    >;
    expect(parsed.repoId).toBe(REPO);
    expect(Object.keys(parsed).sort()).toEqual(['repoId']);
  });

  it('index stores each file body byte-identically', async () => {
    const store = SpannerStore.open(pgGraphConfig(GRAPH_DB));
    try {
      const got = await store.getFileContents(['lib.ts', 'doomed.ts']);
      expect(got.get('lib.ts')).toBe(LIB);
      expect(got.get('doomed.ts')).toBe(DOOMED);
    } finally {
      await store.close();
    }
  });

  it('getFileContents returns only files that HAVE a stored body', async () => {
    const store = SpannerStore.open(pgGraphConfig(GRAPH_DB));
    try {
      const got = await store.getFileContents(['lib.ts', 'does-not-exist.ts']);
      expect([...got.keys()]).toEqual(['lib.ts']);
    } finally {
      await store.close();
    }
  });

  it('a consumer with the PostgreSQL graph DB but NO local checkout reads full bodies via SourceProvider and MCP tools, and drifted local disk prefers stored as-built text', async () => {
    const reader = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-storesrc-pg-reader-'));
    fs.writeFileSync(path.join(reader, 'spannercg.json'), JSON.stringify({ repoId: REPO }));
    __clearAttachCachesForTests();
    try {
      const { default: CodeGraph } = await import('../src/index');
      const cg = await CodeGraph.openForQueries(reader);
      try {
        expect(cg.isAttached()).toBe(true);
        const { createSourceProvider } = await import('../src/mcp/source-provider');
        const src = createSourceProvider(cg);
        const body = await src.text('lib.ts');
        expect(body).toBe(LIB);
        expect(await src.freshness('lib.ts')).toBe('as-built');

        // MCP explore & node tools serve verbatim code with zero local checkout
        const handler = new ToolHandler(cg);
        const exploreRes = await handler.execute('spannercg_explore', {
          query: 'fetchUser decorate validate',
        });
        expect(exploreRes.isError).toBeFalsy();
        const exploreText = exploreRes.content.map((c) => c.text).join('\n');
        expect(exploreText).toContain('return decorate(id);');

        const nodeRes = await handler.execute('spannercg_node', {
          symbol: 'decorate',
          includeCode: true,
        });
        expect(nodeRes.isError).toBeFalsy();
        expect(nodeRes.content.map((c) => c.text).join('\n')).toContain("validate(s) + '!'");

        // Write a drifted local copy of `lib.ts` inside `reader`: fresh SourceProvider
        // must detect drift and serve the index-consistent stored body (`rangesTrustworthy: true`)!
        fs.writeFileSync(path.join(reader, 'lib.ts'), '// local drifted edit\nexport const x = 1;\n');
        const driftedSrc = createSourceProvider(cg);
        const resolvedDrifted = await driftedSrc.resolve('lib.ts');
        expect(resolvedDrifted.freshness).toBe('drifted');
        expect(resolvedDrifted.fromDisk).toBe(false);
        expect(resolvedDrifted.rangesTrustworthy).toBe(true);
        expect(resolvedDrifted.text).toBe(LIB);
      } finally {
        cg.destroy();
      }
    } finally {
      fs.rmSync(reader, { recursive: true, force: true });
    }
  }, 60_000);

  it('incremental sync --store-source updates modified file_contents, adds new files, and cascades deleted files out of file_contents', async () => {
    const git = (...a: string[]) => execFileSync('git', a, { cwd: dir, stdio: 'pipe' });
    fs.writeFileSync(path.join(dir, 'lib.ts'), LIB_V2);
    fs.writeFileSync(path.join(dir, 'added.ts'), ADDED);
    fs.rmSync(path.join(dir, 'doomed.ts'));
    git('add', '-A');
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'edit + add + delete');

    execFileSync(process.execPath, [CLI, 'sync', '--quiet', '--store-source'], {
      cwd: dir,
      env: childWriterEnv({
        SPANNERCG_SPANNER_BACKEND: 'postgres',
        SPANNERCG_SPANNER_DATABASE: GRAPH_DB,
        SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
        SPANNERCG_REGISTRY_DATABASE: REG_DB,
        SPANNERCG_REGISTRY_REPO_ID: REPO,
      }),
      stdio: 'pipe',
      timeout: 90_000,
    });

    const store = SpannerStore.open(pgGraphConfig(GRAPH_DB));
    const pool = createScopedPgPool(pgEnv.appUrl, { max: 2 });
    try {
      const got = await store.getFileContents(['lib.ts', 'added.ts', 'doomed.ts']);
      expect(got.get('lib.ts')).toBe(LIB_V2);
      expect(got.get('added.ts')).toBe(ADDED);
      expect(got.has('doomed.ts')).toBe(false);

      // Verify physical `ON DELETE CASCADE` removal from `"<GRAPH_DB>".file_contents`
      const cascadeRes = await pool.query<{ cnt: number }>(
        `SELECT COUNT(*) AS cnt FROM ${quotePgSchema(GRAPH_DB)}.file_contents WHERE path = $1`,
        ['doomed.ts']
      );
      expect(cascadeRes.rows[0]?.cnt).toBe(0);
    } finally {
      await pool.end();
      await store.close();
    }
  }, 90_000);

  it('default index (without opt-in) stores symbols only — file_contents remains empty', async () => {
    const defaultDb = `cg-storesrc-def-${RUN}`;
    const defaultRepo = `acme/storesrc-def-${RUN}`;
    const defDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-storesrc-pg-def-'));
    try {
      fs.writeFileSync(path.join(defDir, 'lib.ts'), LIB);
      fs.writeFileSync(
        path.join(defDir, 'spannercg.json'),
        JSON.stringify({ repoId: defaultRepo })
      );
      const git = (...a: string[]) => execFileSync('git', a, { cwd: defDir, stdio: 'pipe' });
      git('init', '-q');
      git('add', '-A');
      git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init');

      execFileSync(process.execPath, [CLI, 'index', '--quiet'], {
        cwd: defDir,
        env: childWriterEnv({
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_SPANNER_DATABASE: defaultDb,
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
          SPANNERCG_REGISTRY_DATABASE: REG_DB,
          SPANNERCG_REGISTRY_REPO_ID: defaultRepo,
        }),
        stdio: 'pipe',
        timeout: 90_000,
      });

      const store = SpannerStore.open(pgGraphConfig(defaultDb));
      try {
        const got = await store.getFileContents(['lib.ts']);
        expect(got.size).toBe(0);
        expect(await store.getMetadata('store_source')).toBe('0');
        expect((await store.getNodesByName('fetchUser')).length).toBe(1);
      } finally {
        await store.dropDatabase().catch(() => undefined);
        await store.close().catch(() => undefined);
      }
    } finally {
      fs.rmSync(defDir, { recursive: true, force: true });
    }
  }, 60_000);

  it('redacts config secret values (#383) and excludes .env sensitive files even when indexed with --store-source over PostgreSQL', async () => {
    const SECRET = 'sk-live-PG-DO-NOT-LEAK-9a8b7c6d5e';
    const ENV_SECRET = 'AKIA_PG_DOTENV_DO_NOT_INDEX_998877';
    const secretDb = `cg-storesrc-sec-${RUN}`;
    const secretRepo = `acme/storesrc-sec-${RUN}`;
    const secDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-storesrc-pg-sec-'));
    const secReader = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-storesrc-pg-secread-'));

    try {
      const javaDir = path.join(secDir, 'src/main/java/com/example');
      const resDir = path.join(secDir, 'src/main/resources');
      fs.mkdirSync(javaDir, { recursive: true });
      fs.mkdirSync(resDir, { recursive: true });

      fs.writeFileSync(
        path.join(secDir, 'spannercg.json'),
        JSON.stringify({ repoId: secretRepo })
      );
      fs.writeFileSync(
        path.join(secDir, '.env'),
        `DATABASE_URL=postgresql://leaked_user:${ENV_SECRET}@db.internal:5432/prod\n`
      );
      fs.writeFileSync(
        path.join(secDir, 'pom.xml'),
        '<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId></dependency></dependencies></project>\n'
      );
      fs.writeFileSync(
        path.join(resDir, 'application.properties'),
        `server.port=8080\nspring.datasource.password=${SECRET}\n`
      );
      fs.writeFileSync(
        path.join(resDir, 'application.yml'),
        `app:\n  api:\n    key: "${SECRET}"\n`
      );
      fs.writeFileSync(
        path.join(javaDir, 'DataConfig.java'),
        'package com.example;\n' +
          'import org.springframework.beans.factory.annotation.Value;\n' +
          'public class DataConfig {\n' +
          '  @Value("${spring.datasource.password}") private String dbPass;\n' +
          '  @Value("${app.api.key}") private String apiKey;\n' +
          '}\n'
      );

      const git = (...a: string[]) => execFileSync('git', a, { cwd: secDir, stdio: 'pipe' });
      git('init', '-q');
      git('add', '-A');
      git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init spring + env');

      execFileSync(process.execPath, [CLI, 'index', '--quiet', '--store-source'], {
        cwd: secDir,
        env: childWriterEnv({
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_SPANNER_DATABASE: secretDb,
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
          SPANNERCG_REGISTRY_DATABASE: REG_DB,
          SPANNERCG_REGISTRY_REPO_ID: secretRepo,
        }),
        stdio: 'pipe',
        timeout: 90_000,
      });

      // Verify `.env` was completely excluded from PostgreSQL `files` & `file_contents`
      const pool = createScopedPgPool(pgEnv.appUrl, { max: 2 });
      try {
        const envRows = await pool.query<{ cnt: number }>(
          `SELECT COUNT(*) AS cnt FROM ${quotePgSchema(secretDb)}.files WHERE path LIKE '%.env%'`
        );
        expect(envRows.rows[0]?.cnt).toBe(0);
        const leakedEnvBody = await pool.query<{ cnt: number }>(
          `SELECT COUNT(*) AS cnt FROM ${quotePgSchema(secretDb)}.file_contents WHERE content LIKE $1`,
          [`%${ENV_SECRET}%`]
        );
        expect(leakedEnvBody.rows[0]?.cnt).toBe(0);
      } finally {
        await pool.end();
      }

      // Checkout-free reader attaches through PostgreSQL registry with ZERO local files
      fs.writeFileSync(
        path.join(secReader, 'spannercg.json'),
        JSON.stringify({ repoId: secretRepo })
      );
      __clearAttachCachesForTests();

      const { default: CodeGraph } = await import('../src/index');
      const cg = await CodeGraph.openForQueries(secReader);
      try {
        expect(cg.isAttached()).toBe(true);
        const handler = new ToolHandler(cg);

        // 1. Config KEYS are indexed as `constant` nodes, with zero secret values in metadata
        const constants = (await cg.getNodesByKind('constant')).filter(
          (n) => n.language === 'yaml' || n.language === 'properties'
        );
        expect(constants.find((n) => n.qualifiedName === 'spring.datasource.password')).toBeDefined();
        expect(constants.find((n) => n.qualifiedName === 'app.api.key')).toBeDefined();
        for (const n of constants) {
          expect(n.docstring ?? '').not.toContain(SECRET);
          expect(n.signature ?? '').not.toContain(SECRET);
          expect(n.name).not.toContain(SECRET);
        }

        // 2. `spannercg_explore` serves DataConfig Java code from PG `file_contents`
        //    and surfaces config keys, while NEVER dumping `SECRET`!
        const exploreRes = await handler.execute('spannercg_explore', {
          query: 'DataConfig dbPass apiKey spring.datasource.password app.api.key',
        });
        const exploreText = exploreRes.content.map((c) => c.text).join('\n');
        expect(exploreText).toContain('DataConfig');
        expect(exploreText).toContain('password');
        expect(exploreText).not.toContain(SECRET);
        expect(exploreText).not.toContain(ENV_SECRET);
        if (pgEnv.appPassword) {
          expect(exploreText).not.toContain(pgEnv.appPassword);
        }

        // 3. `spannercg_node` with `includeCode: true` (qualified, bare name, trail-follow, & file-view)
        const checkNoLeak = async (args: Record<string, unknown>) => {
          const res = await handler.execute('spannercg_node', args);
          const txt = res.content.map((c) => c.text).join('\n');
          expect(txt).not.toContain(SECRET);
          expect(txt).not.toContain(ENV_SECRET);
          return txt;
        };

        const qnTxt = await checkNoLeak({
          symbol: 'spring.datasource.password',
          includeCode: true,
        });
        expect(qnTxt).toContain('password');

        await checkNoLeak({ symbol: 'password', includeCode: true });
        await checkNoLeak({ symbol: 'key', includeCode: true });
        await checkNoLeak({
          symbol: 'password',
          file: 'application.properties',
          includeCode: true,
        });
        await checkNoLeak({ file: 'application.properties' });
        await checkNoLeak({ file: 'application.yml' });
      } finally {
        cg.destroy();
      }

      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      const st = SpannerStore.open(pgGraphConfig(secretDb));
      await st.dropDatabase().catch(() => undefined);
      await st.close().catch(() => undefined);
      fs.rmSync(secDir, { recursive: true, force: true });
      fs.rmSync(secReader, { recursive: true, force: true });
    }
  }, 120_000);
});

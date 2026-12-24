/**
 * PostgreSQL Parity Port of `__tests__/cli-cross-repo-omni.test.ts`
 * (`__tests__/cli-cross-repo-pg.test.ts`).
 *
 * Drives the built CLI (`dist/bin/codegraph.js`) end-to-end across two sibling
 * repositories sharing one PostgreSQL database (`pgEnv.appUrl`, non-superuser
 * role) and registry catalog schema under `egress-guard.cjs`:
 *   - From `service-a`'s checkout — and from a BARE directory with no checkout
 *     or `spannercg.json` at all (registry coordinates in env only) — every
 *     read command invoked with `--repo library-b` (`query`, `node`, `callers`,
 *     `callees`, `impact`, `files`, `affected`) answers from `library-b`'s
 *     PostgreSQL graph schema, including its STORED source bodies (`library-b`
 *     is never checked out there).
 *   - The local (no-`--repo`) path continues answering about `service-a`.
 *   - An unknown `--repo` name lists servable repos and exits non-zero without
 *     leaking credentials.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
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
const REG_DB = `reg-xrcli-${RUN}`;
const A = { gdb: `cg-xrcli-a-${RUN}`, repoId: 'acme/service-a' };
const B = { gdb: `cg-xrcli-b-${RUN}`, repoId: 'acme/library-b' };
const B_BODY = "  return u + '?retry=1';";

let pgEnv!: PgTestEnvironment;
let dirA = '';
let bareDir = '';
let scratchHome = '';
let egressLog = '';
const dirs: string[] = [];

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

function buildCleanBaseEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (
      k.startsWith('SPANNERCG_REGISTRY_') ||
      k.startsWith('SPANNERCG_SPANNER_') ||
      k === 'SPANNERCG_BACKEND' ||
      k === 'SPANNERCG_POSTGRES_URL' ||
      k === 'SPANNERCG_POSTGRES_PASSWORD_CMD'
    ) {
      continue;
    }
    env[k] = v;
  }
  const existingNodeOpts = env.NODE_OPTIONS ? `${env.NODE_OPTIONS} ` : '';
  return {
    ...env,
    XDG_CONFIG_HOME: scratchHome,
    APPDATA: scratchHome,
    GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-no-adc.json',
    SPANNERCG_TELEMETRY: '0',
    SPANNERCG_NO_DAEMON: '1',
    SPANNERCG_NO_WATCHDOG: '1',
    SPANNERCG_WASM_RELAUNCHED: '1',
    ...(isLoopback(pgEnv.host)
      ? {
          NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
          SPANNERCG_EGRESS_LOG: egressLog,
        }
      : {}),
  };
}

function buildReaderEnv(): NodeJS.ProcessEnv {
  return {
    ...buildCleanBaseEnv(),
    SPANNERCG_SPANNER_BACKEND: 'postgres',
    SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
    SPANNERCG_REGISTRY_DATABASE: REG_DB,
  };
}

function makeRepo(gdb: string, repoId: string, files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-xrcli-pg-'));
  for (const [f, c] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, f), c);
  }
  // Identity only — coordinates ride the writer child's env; the push's
  // registry row maps repoId -> gdb in PostgreSQL.
  fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId }));
  const git = (...a: string[]) => execFileSync('git', a, { cwd: dir, stdio: 'pipe' });
  git('init', '-q');
  git('add', '-A');
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init');
  execFileSync(process.execPath, [CLI, 'index', '--store-source'], {
    cwd: dir,
    env: {
      ...buildReaderEnv(),
      SPANNERCG_SPANNER_DATABASE: gdb,
      SPANNERCG_REGISTRY_REPO_ID: repoId,
    },
    stdio: 'pipe',
    timeout: 90_000,
  });
  return dir;
}

/**
 * Run the CLI and return stdout; on non-zero exit, throw with stderr attached
 * so any routing failure is immediately legible.
 */
function cli(cwd: string, args: string[], extraEnv?: NodeJS.ProcessEnv): string {
  try {
    return execFileSync(process.execPath, [CLI, ...args], {
      cwd,
      encoding: 'utf-8',
      env: { ...buildReaderEnv(), ...extraEnv },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 60_000,
    });
  } catch (err) {
    const e = err as { stdout?: string | Buffer; stderr?: string | Buffer; status?: number };
    throw new Error(
      `spannercg ${args.join(' ')} exited ${e.status}\nstdout:\n${e.stdout}\nstderr:\n${e.stderr}`
    );
  }
}

describePg('cross-repo --repo over live PostgreSQL (CLI)', () => {
  beforeAll(async () => {
    pgEnv = await requirePg();
    scratchHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-xrcli-pg-home-'));
    egressLog = path.join(scratchHome, 'egress-violations.jsonl');
    dirs.push(scratchHome);

    const dirB = makeRepo(B.gdb, B.repoId, {
      'builder.ts':
        `export function buildRequest(url: string): string {\n  return retryHook(url);\n}\n` +
        `export function retryHook(u: string): string {\n${B_BODY}\n}\n`,
      'builder.test.ts':
        `import { buildRequest } from './builder';\n` +
        `export function checks() { return buildRequest('u'); }\n`,
    });
    dirA = makeRepo(A.gdb, A.repoId, {
      'main.ts': `export function handleOrder(id: string): string {\n  return id.toUpperCase();\n}\n`,
    });

    // service-a also needs a LOCAL index for the no-`--repo` test: a
    // coordinate-free run with an isolated empty XDG_CONFIG_HOME builds
    // `.spannercg/` locally without touching remote PostgreSQL.
    execFileSync(process.execPath, [CLI, 'index'], {
      cwd: dirA,
      env: buildCleanBaseEnv(),
      stdio: 'pipe',
      timeout: 90_000,
    });

    bareDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-xrcli-pg-bare-'));
    dirs.push(dirA, dirB, bareDir);
  }, 180_000);

  afterAll(async () => {
    for (const d of dirs) {
      fs.rmSync(d, { recursive: true, force: true });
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

  it('query --repo library-b finds library-b symbols (from service-a checkout)', () => {
    expect(cli(dirA, ['query', 'buildRequest', '--repo', 'library-b'])).toContain('buildRequest');
  }, 60_000);

  it('node --repo library-b returns the STORED body (library-b never checked out)', () => {
    const out = cli(dirA, ['node', 'retryHook', '--repo', 'library-b']);
    expect(out).toContain('retryHook');
    expect(out).toContain("u + '?retry=1'");
  }, 60_000);

  it('callers --repo library-b finds the caller of retryHook', () => {
    expect(cli(dirA, ['callers', 'retryHook', '--repo', 'library-b'])).toContain('buildRequest');
  }, 60_000);

  it('callees --repo library-b finds what buildRequest calls', () => {
    expect(cli(dirA, ['callees', 'buildRequest', '--repo', 'library-b'])).toContain('retryHook');
  }, 60_000);

  it('impact --repo library-b reports buildRequest as a dependent of retryHook', () => {
    expect(cli(dirA, ['impact', 'retryHook', '--repo', 'library-b'])).toContain('buildRequest');
  }, 60_000);

  it('files --repo library-b lists library-b files', () => {
    expect(cli(dirA, ['files', '--repo', 'library-b'])).toContain('builder.ts');
  }, 60_000);

  it('affected --repo library-b traces the test that depends on builder.ts', () => {
    expect(cli(dirA, ['affected', 'builder.ts', '--repo', 'library-b'])).toContain(
      'builder.test.ts'
    );
  }, 60_000);

  it('the local path (no --repo) still answers about service-a', () => {
    expect(cli(dirA, ['node', 'handleOrder'])).toContain('handleOrder');
  }, 60_000);

  it('an unknown --repo name lists the servable repos, redacts credentials, and exits non-zero', () => {
    let msg = '';
    try {
      cli(dirA, ['query', 'x', '--repo', 'nonesuch']);
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toContain('acme/library-b');
    if (pgEnv.appPassword) {
      expect(msg).not.toContain(pgEnv.appPassword);
    }
  }, 60_000);

  it('--repo works with NO local checkout — registry coords from env only (zero GCP egress)', () => {
    const out = execFileSync(
      process.execPath,
      [CLI, 'query', 'buildRequest', '--repo', 'library-b'],
      {
        cwd: bareDir,
        encoding: 'utf-8',
        env: {
          ...buildCleanBaseEnv(),
          SPANNERCG_SPANNER_BACKEND: 'postgres',
          SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
          SPANNERCG_REGISTRY_DATABASE: REG_DB,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 60_000,
      }
    );
    expect(out).toContain('buildRequest');
    expect(fs.existsSync(egressLog)).toBe(false);
  }, 60_000);
});

/**
 * Phase 1 End-to-End Verification Gate (`__tests__/phase1-gate-pg.test.ts`).
 *
 * Mechanically verifies every Phase 1 milestone requirement from
 * `docs/postgres/IMPLEMENTATION_TRACKER.md` §1 against live PostgreSQL
 * (`pgEnv.appUrl` non-superuser least-privilege role + zero GCP egress):
 *   1. `spannercg index` (with `--store-source`, bootstrapping PostgreSQL
 *      registry + per-repo graph schemas, epoch 1 claim, and `DONE` commit);
 *   2. `spannercg repos` (`--json` and human output);
 *   3. `spannercg_explore` (both MCP `ToolHandler` + `RepoRouter` remote mode
 *      without local checkout AND CLI `spannercg explore --repo ...`);
 *   4. `spannercg sync` (incremental update with local `.spannercg/` +
 *      `RepoRouter` handle invalidation on microsecond `updated_at` bump);
 *   5. `spannercg sync --no-local-state` (stateless `$TMPDIR` hydration from
 *      PostgreSQL + delta push + zero `.spannercg` left on disk + 100%
 *      golden-oracle equivalence against fresh SQLite);
 *   6. `spannercg drop-repo <repoId> --yes` (`DROP SCHEMA CASCADE` + registry
 *      purge + preserved `spannercg.json` `repoId`/`exclude` + clean re-`index`).
 */

import { it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CodeGraph } from '../src/index';
import { SpannerStore } from '../src/db/spanner-store';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import { RepoRouter } from '../src/mcp/repo-router';
import { ToolHandler } from '../src/mcp/tools';
import type { QueryBuilder } from '../src/db/queries';
import { RegistryStore } from '../src/registry/registry-store';
import { describePg, requirePg, type PgTestEnvironment } from './helpers/pg-test-env';

const CLI_BIN = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');

let pgEnv!: PgTestEnvironment;

beforeAll(async () => {
  pgEnv = await requirePg();
  await initGrammars();
  await loadAllGrammars();
});

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

describePg('Phase 1 Gate: index, sync, sync --no-local-state, repos, drop-repo, and spannercg_explore', () => {
  it('completes the full CLI + MCP remote lifecycle against live PostgreSQL with zero GCP egress', async () => {
    const runTag = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
    const regSlug = `reg-p1g-${runTag}`;
    const repoId = `acme/checkout-${runTag}`;
    const graphSchema = `cg-acme-checkout-${runTag}`.slice(0, 30).replace(/-+$/, '');

    const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-p1g-repo-'));
    const bareDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-p1g-bare-'));
    const xdgHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-p1g-xdg-'));
    const egressLog = path.join(xdgHome, 'egress-violations.jsonl');

    const baseChildEnv = (): NodeJS.ProcessEnv => {
      const env: NodeJS.ProcessEnv = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (
          k.startsWith('SPANNERCG_SPANNER_') ||
          k.startsWith('SPANNERCG_REGISTRY_') ||
          k === 'SPANNERCG_BACKEND' ||
          k === 'SPANNERCG_POSTGRES_URL'
        ) {
          continue;
        }
        env[k] = v;
      }
      const existingNodeOpts = env.NODE_OPTIONS ? `${env.NODE_OPTIONS} ` : '';
      return {
        ...env,
        XDG_CONFIG_HOME: xdgHome,
        APPDATA: xdgHome,
        GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-no-adc.json',
        SPANNERCG_TELEMETRY: '0',
        SPANNERCG_NO_DAEMON: '1',
        SPANNERCG_NO_WATCHDOG: '1',
        SPANNERCG_WASM_RELAUNCHED: '1',
        SPANNERCG_SPANNER_BACKEND: 'postgres',
        SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
        SPANNERCG_REGISTRY_DATABASE: regSlug,
        ...(isLoopback(pgEnv.host)
          ? {
              NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
              SPANNERCG_EGRESS_LOG: egressLog,
            }
          : {}),
      };
    };

    const runCli = (cwd: string, args: string[], extraEnv?: Record<string, string>): string => {
      try {
        return execFileSync(process.execPath, [CLI_BIN, ...args], {
          cwd,
          encoding: 'utf8',
          env: { ...baseChildEnv(), ...extraEnv },
          stdio: ['ignore', 'pipe', 'pipe'],
          timeout: 90_000,
        });
      } catch (err) {
        const e = err as { stdout?: string | Buffer; stderr?: string | Buffer; status?: number };
        throw new Error(
          `spannercg ${args.join(' ')} exited ${String(e.status)}\nstdout:\n${String(e.stdout)}\nstderr:\n${String(e.stderr)}`
        );
      }
    };

    const git = (...args: string[]): string =>
      execFileSync('git', args, { cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

    try {
      // Seed git repository with committed `spannercg.json` (identity + excludes only, zero coordinates)
      fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
      fs.writeFileSync(
        path.join(repoDir, 'spannercg.json'),
        JSON.stringify({ repoId, exclude: ['**/fixtures/'] }, null, 2) + '\n'
      );
      fs.writeFileSync(
        path.join(repoDir, 'src', 'pricing.ts'),
        [
          'export function computeTotalCents(subtotal: number, taxRate: number): number {',
          '  return Math.round(subtotal * (1 + taxRate));',
          '}',
          '',
        ].join('\n')
      );
      fs.writeFileSync(
        path.join(repoDir, 'src', 'checkout.ts'),
        [
          "import { computeTotalCents } from './pricing';",
          '',
          'export function submitOrder(orderId: string, subtotal: number): string {',
          '  const cents = computeTotalCents(subtotal, 0.08);',
          '  return `${orderId}:${cents}`;',
          '}',
          '',
        ].join('\n')
      );
      fs.writeFileSync(
        path.join(repoDir, 'src', 'legacy.ts'),
        'export function deprecatedCoupon(): string {\n  return "OLD10";\n}\n'
      );

      git('init', '-q');
      git('add', '-A');
      git('-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'initial checkout');
      const sha1 = git('rev-parse', 'HEAD');

      // Write non-secret machine config (`~/.config/spannercg/config.json`) via PG coordinates
      // (Note: childEnv sets Layer-1 env `SPANNERCG_SPANNER_BACKEND=postgres` + `SPANNERCG_POSTGRES_URL`,
      // and we keep a local `.spannercg/` workbench during Step 1 by NOT setting `SPANNERCG_SPANNER_DATABASE`
      // so both local-workbench `sync` and `--no-local-state` `sync` are tested!)

      // ── 1. `spannercg index --store-source` ──────────────────────────────
      runCli(repoDir, ['index', '--store-source', repoDir]);
      expect(fs.existsSync(path.join(repoDir, '.spannercg', 'spannercg.db'))).toBe(true);

      // ── 2. `spannercg repos` (`--json` and human output) ─────────────────
      const reposJsonRaw = runCli(bareDir, ['repos', '--json']);
      const reposList = JSON.parse(reposJsonRaw) as Array<{
        repoId: string;
        graphDatabase: string;
        headSha: string | null;
        updatedAt: string;
      }>;
      expect(reposList).toHaveLength(1);
      expect(reposList[0]!.repoId).toBe(repoId);
      expect(reposList[0]!.graphDatabase).toBe(graphSchema);
      expect(reposList[0]!.headSha).toBe(sha1);

      const reposText = runCli(bareDir, ['repos']);
      expect(reposText).toContain(repoId);
      expect(reposText).toContain(sha1.slice(0, 8));

      // ── 3. `spannercg_explore` (MCP RepoRouter + CLI `explore --repo`) ───
      const router = new RepoRouter(
        {
          backend: 'postgres',
          instance: 'postgres',
          database: regSlug,
          postgresUrl: pgEnv.appUrl,
        } as never,
        { resolveFreshnessTtlMs: 0 }
      );
      const mcpHandler = new ToolHandler(null);
      mcpHandler.setRepoRouter(router);

      try {
        const mcpExplore1 = await mcpHandler.execute('spannercg_explore', {
          query: 'submitOrder computeTotalCents',
          repo: repoId,
        });
        expect(mcpExplore1.isError).toBeFalsy();
        const mcpText1 = mcpExplore1.content[0]?.text ?? '';
        expect(mcpText1).toContain('submitOrder');
        expect(mcpText1).toContain('computeTotalCents');
        // Stored source body served directly from PostgreSQL `file_contents` with no local checkout!
        expect(mcpText1).toContain('Math.round(subtotal * (1 + taxRate))');

        const cliExplore1 = runCli(bareDir, [
          'explore',
          'submitOrder',
          'computeTotalCents',
          '--repo',
          repoId,
          '--no-daemon',
        ]);
        expect(cliExplore1).toContain('submitOrder');
        expect(cliExplore1).toContain('Math.round(subtotal * (1 + taxRate))');

        // ── 4. `spannercg sync` (incremental update with local `.spannercg/`) ──
        fs.writeFileSync(
          path.join(repoDir, 'src', 'discount.ts'),
          [
            'export function applyPromoDiscount(cents: number): number {',
            '  return Math.max(0, cents - 500);',
            '}',
            '',
          ].join('\n')
        );
        fs.writeFileSync(
          path.join(repoDir, 'src', 'checkout.ts'),
          [
            "import { computeTotalCents } from './pricing';",
            "import { applyPromoDiscount } from './discount';",
            '',
            'export function submitOrder(orderId: string, subtotal: number): string {',
            '  const cents = applyPromoDiscount(computeTotalCents(subtotal, 0.08));',
            '  return `${orderId}:${cents}`;',
            '}',
            '',
          ].join('\n')
        );
        fs.rmSync(path.join(repoDir, 'src', 'legacy.ts'));
        git('add', '-A');
        git('-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'add promo discount');
        const sha2 = git('rev-parse', 'HEAD');

        runCli(repoDir, ['sync', '--store-source', repoDir]);

        // RepoRouter detects updated `repos.updated_at` timestamp and serves `applyPromoDiscount`
        const mcpExplore2 = await mcpHandler.execute('spannercg_explore', {
          query: 'submitOrder applyPromoDiscount',
          repo: repoId,
        });
        expect(mcpExplore2.isError).toBeFalsy();
        const mcpText2 = mcpExplore2.content[0]?.text ?? '';
        expect(mcpText2).toContain('applyPromoDiscount');
        expect(mcpText2).toContain('Math.max(0, cents - 500)');

        const reposAfterSync = JSON.parse(runCli(bareDir, ['repos', '--json'])) as Array<{
          headSha: string | null;
        }>;
        expect(reposAfterSync[0]!.headSha).toBe(sha2);
      } finally {
        router.closeAll();
      }

      // ── 5. `spannercg sync --no-local-state` (stateless delta hydration) ──
      fs.rmSync(path.join(repoDir, '.spannercg'), { recursive: true, force: true });
      fs.writeFileSync(
        path.join(repoDir, 'src', 'pricing.ts'),
        [
          'export function computeTotalCents(subtotal: number, taxRate: number): number {',
          '  const fee = 25;',
          '  return Math.round(subtotal * (1 + taxRate)) + fee;',
          '}',
          '',
        ].join('\n')
      );
      git('add', '-A');
      git('-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'add processing fee');
      const sha3 = git('rev-parse', 'HEAD');

      runCli(repoDir, ['sync', '--no-local-state', '--store-source', repoDir]);
      // Zero `.spannercg` directory left in the checkout!
      expect(fs.existsSync(path.join(repoDir, '.spannercg'))).toBe(false);

      // Verify remote graph matches a fresh from-scratch SQLite index 100% (natural-key oracle)
      const oracleDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-p1g-oracle-'));
      let remoteGraph: SpannerStore | null = null;
      try {
        fs.mkdirSync(path.join(oracleDir, 'src'), { recursive: true });
        for (const f of fs.readdirSync(path.join(repoDir, 'src'))) {
          fs.copyFileSync(path.join(repoDir, 'src', f), path.join(oracleDir, 'src', f));
        }
        const cgOracle = await CodeGraph.init(oracleDir, { index: false });
        try {
          await cgOracle.indexAll({});
          const qRef = (cgOracle as unknown as { queries: QueryBuilder }).queries;
          const rawRef = (
            qRef as unknown as { db: { prepare(sql: string): { all(): unknown[] } } }
          ).db;
          const freshNodes = (
            rawRef
              .prepare(
                'SELECT kind, name, file_path, start_line, end_line FROM nodes ORDER BY file_path, start_line, kind, name'
              )
              .all() as Array<Record<string, unknown>>
          ).map((r) => JSON.stringify(r));
          const freshEdges = (
            rawRef
              .prepare(
                "SELECT s.file_path || ':' || s.name AS src, t.file_path || ':' || t.name AS tgt, e.kind AS kind, e.line AS line, COALESCE(e.provenance,'') AS prov FROM edges e JOIN nodes s ON s.id=e.source JOIN nodes t ON t.id=e.target ORDER BY src, tgt, kind, line"
              )
              .all() as Array<Record<string, unknown>>
          ).map((r) => JSON.stringify(r));

          remoteGraph = SpannerStore.open({
            backend: 'postgres',
            instance: 'postgres',
            database: graphSchema,
            postgresUrl: pgEnv.appUrl,
          });
          const remoteDump = await remoteGraph.dumpGraphForVerification();
          expect(remoteDump.nodes).toEqual(freshNodes);
          expect(remoteDump.edges).toEqual(freshEdges);
        } finally {
          cgOracle.destroy();
        }
      } finally {
        await remoteGraph?.close().catch(() => undefined);
        fs.rmSync(oracleDir, { recursive: true, force: true });
      }

      const reposAfterStateless = JSON.parse(runCli(bareDir, ['repos', '--json'])) as Array<{
        headSha: string | null;
      }>;
      expect(reposAfterStateless[0]!.headSha).toBe(sha3);

      // ── 6. `spannercg drop-repo <repoId> --yes` + immediate re-`index` ───
      runCli(repoDir, ['drop-repo', repoId, repoDir, '--yes']);

      const reposAfterDrop = JSON.parse(runCli(bareDir, ['repos', '--json'])) as unknown[];
      expect(reposAfterDrop).toEqual([]);

      // Committed `spannercg.json` keeps `repoId` and `exclude` intact!
      const committedCfg = JSON.parse(
        fs.readFileSync(path.join(repoDir, 'spannercg.json'), 'utf8')
      );
      expect(committedCfg).toMatchObject({ repoId, exclude: ['**/fixtures/'] });

      // Immediate re-index succeeds cleanly against the freshly dropped repo
      runCli(repoDir, ['index', '--no-local-state', '--store-source', repoDir]);
      const reposAfterReindex = JSON.parse(runCli(bareDir, ['repos', '--json'])) as Array<{
        repoId: string;
        headSha: string | null;
      }>;
      expect(reposAfterReindex).toHaveLength(1);
      expect(reposAfterReindex[0]!.repoId).toBe(repoId);
      expect(reposAfterReindex[0]!.headSha).toBe(sha3);

      // Zero GCP / non-loopback egress violations recorded across all child CLI runs!
      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      // Cleanup graph + registry schemas
      const gCleanup = SpannerStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: graphSchema,
        postgresUrl: pgEnv.appUrl,
      });
      await gCleanup.dropDatabase().catch(() => undefined);
      await gCleanup.close().catch(() => undefined);

      const rCleanup = RegistryStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: regSlug,
        postgresUrl: pgEnv.appUrl,
      });
      await rCleanup.dropDatabase().catch(() => undefined);
      await rCleanup.close().catch(() => undefined);

      for (const dir of [repoDir, bareDir, xdgHome]) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  }, 180_000);
});

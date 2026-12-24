/**
 * PostgreSQL Parity Port of `__tests__/registry-drift-chain-omni.test.ts`
 * (`__tests__/registry-drift-chain-pg.test.ts` — `REQ-PAR-03`, `REQ-PAR-06`, `REQ-AWS-01..02`, `REQ-SEC-03`).
 *
 * Drives five sequential "weekly" git commit snapshots through `sync --scip` +
 * fused `pushToSpanner()` against live PostgreSQL (`pgEnv.appUrl`, non-superuser
 * role, under `egress-guard.cjs`):
 *   - Hop 0: initial multi-file TypeScript + SCIP index & fused push;
 *   - Hop 1: file addition (`c.ts` calling `beta`) + regenerated SCIP;
 *   - Hop 2: comment-only touch (`a.ts`) against a STALE SCIP artifact (gate no-op);
 *   - Hop 3: line-shifting signature edit (`alpha` +3 lines -> unbind) + file deletion (`c.ts`);
 *   - Hop 4: file rename (`b.ts` -> `core.ts`) + regenerated SCIP;
 *   - Hop 5: in-place symbol addition (`delta()` calling `alpha`) + regenerated SCIP.
 *
 * At EVERY commit step (`hop0`..`hop5`), verifies:
 *   1. Graph (`nodes`, `edges`, `files`, `unresolved_refs`) and registry (`registry_files`)
 *      counts match local SQLite;
 *   2. `repos.head_sha` tracks `git rev-parse HEAD`, `active_job_id` is `null`,
 *      and latest `index_jobs.state` is `'DONE'`;
 *   3. Two-way natural-key graph dump (`dumpGraphForVerification`) matches local SQLite 100%;
 *   4. `sampledRowOracle` verifies column-level equality across all 6 data-plane tables.
 *
 * Closing oracle indexes the final working tree from scratch into separate
 * PostgreSQL graph + registry schemas and demands exact equality with the
 * 5-hop drifted stores.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CodeGraph } from '../src';
import {
  quotePgSchema,
  toPgRegistrySchema,
} from '../src/backends/postgres/pg-ident';
import { __clearAttachCachesForTests } from '../src/db/attach-resolver';
import type { QueryBuilder } from '../src/db/queries';
import { SpannerStore, type SpannerStoreOptions } from '../src/db/spanner-store';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import {
  PENDING_RECEIPT_FINGERPRINT,
  RegistryStore,
  type RegistryConfig,
} from '../src/registry/registry-store';
import {
  createRowOracleQueryFn,
  createScopedPgPool,
  describePg,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';
import { sampledRowOracle } from './helpers/row-sample-oracle';

// Enforce zero non-loopback TCP & zero *.googleapis.com DNS in-process:
// eslint-disable-next-line @typescript-eslint/no-require-imports
require('./helpers/egress-guard.cjs');

// eslint-disable-next-line @typescript-eslint/no-require-imports
const EXTRACTOR_VERSION = (require('../package.json') as { version: string }).version;

// ---- minimal proto3 scip writer (mirrors registry-drift-chain-omni.test.ts) ----
function varint(n: number): number[] {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    out.push(b);
  } while (n > 0);
  return out;
}
function field(num: number, wt: number): number[] {
  return varint((num << 3) | wt);
}
function lenDelim(num: number, payload: number[] | Buffer): number[] {
  const bytes = Array.isArray(payload) ? payload : [...payload];
  return [...field(num, 2), ...varint(bytes.length), ...bytes];
}
function str(num: number, s: string): number[] {
  return lenDelim(num, Buffer.from(s, 'utf8'));
}
function vint(num: number, n: number): number[] {
  return [...field(num, 0), ...varint(n)];
}
function occurrence(line: number, symbol: string, roles = 0): number[] {
  return lenDelim(2, [
    ...lenDelim(8, [...vint(1, line), ...vint(2, 0), ...vint(3, 5)]),
    ...str(2, symbol),
    ...(roles ? vint(3, roles) : []),
  ]);
}
function document(relativePath: string, parts: number[][]): number[] {
  return lenDelim(2, [...str(1, relativePath), ...parts.flat()]);
}
function scipIndex(docs: number[][]): Buffer {
  return Buffer.from(docs.flat());
}

const sym = (f: string, fn: string) => `scip-x npm t 1 \`${f}\`/${fn}().`;

function writeCorpus(
  dir: string,
  files: Record<string, { fn: string; line: number; calls?: Array<{ sym: string; line: number }> }>
): string {
  const docs: number[][] = [];
  for (const [file, d] of Object.entries(files)) {
    const parts: number[][] = [occurrence(d.line, sym(file, d.fn), 1)];
    for (const c of d.calls ?? []) parts.push(occurrence(c.line, c.sym));
    docs.push(document(file, parts));
  }
  const p = path.join(dir, 'index.scip');
  fs.writeFileSync(p, scipIndex(docs));
  return p;
}

const ENV_KEYS_TO_ISOLATE = [
  'SPANNERCG_SPANNER_BACKEND',
  'SPANNERCG_BACKEND',
  'SPANNERCG_POSTGRES_URL',
  'SPANNERCG_POSTGRES_PASSWORD_CMD',
  'SPANNERCG_SPANNER_DATABASE',
  'SPANNERCG_SPANNER_INSTANCE',
  'SPANNERCG_SPANNER_PROJECT',
  'SPANNERCG_SPANNER_ENDPOINT',
  'SPANNERCG_REGISTRY_DATABASE',
  'SPANNERCG_REGISTRY_REPO_ID',
  'GOOGLE_APPLICATION_CREDENTIALS',
  'XDG_CONFIG_HOME',
  'APPDATA',
] as const;

let pgEnv!: PgTestEnvironment;

function pgGraphConfig(database: string): SpannerStoreOptions {
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  };
}

function pgRegistryCoords(database: string): RegistryConfig {
  return {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database,
    postgresUrl: pgEnv.appUrl,
  } as unknown as RegistryConfig;
}

beforeAll(async () => {
  pgEnv = await requirePg();
  await initGrammars();
  await loadAllGrammars();
});

afterAll(async () => {
  if (!pgEnv) return;
  await pgEnv.stop();
});

describePg('weeks-drift chain: graph + registry stay aligned (live PostgreSQL)', () => {
  it('5 hops of drift converge both stores at every commit step; fresh index+push of the final tree matches 100%', async () => {
    const suffix = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
    const graphDb = `cg-it-drift-${suffix}`;
    const regDb = `reg-it-drift-${suffix}`;
    const REPO = 'drift-fixture';
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-drift-pg-'));
    const scratchHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-drift-pg-home-'));
    const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'pipe' });
    const commit = (msg: string) => {
      git('add', '-A');
      git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', msg);
    };

    // Snapshot 0: a.ts defines alpha; b.ts defines beta and calls alpha.
    fs.writeFileSync(
      path.join(dir, 'a.ts'),
      'export function alpha(): number {\n  return 1;\n}\n'
    );
    fs.writeFileSync(
      path.join(dir, 'b.ts'),
      "import { alpha } from './a';\nexport function beta(): number {\n  return alpha();\n}\n"
    );
    fs.writeFileSync(path.join(dir, 'spannercg.json'), JSON.stringify({ repoId: REPO }));
    git('init', '-q');
    commit('week 0');

    const savedEnv: Record<string, string | undefined> = {};
    for (const k of ENV_KEYS_TO_ISOLATE) {
      savedEnv[k] = process.env[k];
      delete process.env[k];
    }

    const pins: Record<string, string> = {
      SPANNERCG_SPANNER_BACKEND: 'postgres',
      SPANNERCG_POSTGRES_URL: pgEnv.appUrl,
      SPANNERCG_SPANNER_DATABASE: graphDb,
      SPANNERCG_REGISTRY_DATABASE: regDb,
      SPANNERCG_REGISTRY_REPO_ID: REPO,
      GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-pg-no-adc.json',
      XDG_CONFIG_HOME: scratchHome,
      APPDATA: scratchHome,
    };
    for (const [k, v] of Object.entries(pins)) {
      process.env[k] = v;
    }
    __clearAttachCachesForTests();

    let scip = writeCorpus(dir, {
      'a.ts': { fn: 'alpha', line: 0 },
      'b.ts': { fn: 'beta', line: 1, calls: [{ sym: sym('a.ts', 'alpha'), line: 2 }] },
    });

    const cg = await CodeGraph.init(dir, { index: false });
    const oraclePool = createScopedPgPool(pgEnv.appUrl, { max: 4 });

    const dropPair = async (gDb: string, rDb: string) => {
      const reg = RegistryStore.open(pgRegistryCoords(rDb));
      await reg.dropDatabase().catch(() => undefined);
      await reg.close().catch(() => undefined);
      const g = SpannerStore.open(pgGraphConfig(gDb));
      await g.dropDatabase().catch(() => undefined);
      await g.close().catch(() => undefined);
    };

    let hopIndex = 0;

    async function assertAligned(label: string): Promise<void> {
      hopIndex++;
      const qGraph = quotePgSchema(graphDb);
      const regSchemaName = toPgRegistrySchema(regDb);
      const qReg = quotePgSchema(regSchemaName);

      // 1. Counts across both PostgreSQL schemas vs local SQLite truth.
      const queries = (cg as unknown as { queries: QueryBuilder }).queries;
      const raw = (
        queries as unknown as {
          db: {
            prepare(sql: string): {
              get(): unknown;
              all(): unknown[];
            };
          };
        }
      ).db;
      const lc = raw
        .prepare(
          'SELECT (SELECT COUNT(*) FROM nodes) n,' +
            '(SELECT COUNT(*) FROM edges) e,' +
            '(SELECT COUNT(*) FROM files) f,' +
            '(SELECT COUNT(*) FROM unresolved_refs) u'
        )
        .get() as Record<string, number>;

      const gcRes = await oraclePool.query<{ n: number; e: number; f: number; u: number }>(
        `SELECT
           (SELECT COUNT(*) FROM ${qGraph}.nodes) AS n,
           (SELECT COUNT(*) FROM ${qGraph}.edges) AS e,
           (SELECT COUNT(*) FROM ${qGraph}.files) AS f,
           (SELECT COUNT(*) FROM ${qGraph}.unresolved_refs) AS u`
      );
      const gc = gcRes.rows[0]!;
      for (const k of ['n', 'e', 'f', 'u'] as const) {
        expect(Number(gc[k]), `${label}: graph ${k}`).toBe(Number(lc[k]));
      }

      const rcRes = await oraclePool.query<{ f: number; pending: number }>(
        `SELECT
           (SELECT COUNT(*) FROM ${qReg}.registry_files WHERE repo_id = $1) AS f,
           (SELECT COUNT(*) FROM ${qReg}.registry_files WHERE repo_id = $1 AND fingerprint = $2) AS pending`,
        [REPO, PENDING_RECEIPT_FINGERPRINT]
      );
      expect(Number(rcRes.rows[0]!.f), `${label}: receipts`).toBe(Number(lc.f));
      expect(Number(rcRes.rows[0]!.pending), `${label}: zero pending sentinels`).toBe(0);

      // 2. head_sha tracks git HEAD; no live job; latest job is DONE.
      const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir }).toString().trim();
      const repoRes = await oraclePool.query<{
        head_sha: string | null;
        active_job_id: string | null;
      }>(`SELECT head_sha, active_job_id FROM ${qReg}.repos WHERE repo_id = $1`, [REPO]);
      expect(repoRes.rows[0]!.head_sha, `${label}: head_sha`).toBe(head);
      expect(repoRes.rows[0]!.active_job_id, `${label}: no live job`).toBeNull();

      const jobRes = await oraclePool.query<{ state: string }>(
        `SELECT state
         FROM ${qReg}.index_jobs
         WHERE repo_id = $1
         ORDER BY created_at DESC, epoch DESC
         LIMIT 1`,
        [REPO]
      );
      expect(jobRes.rows[0]!.state, `${label}: latest job DONE`).toBe('DONE');

      // 3. Full two-way natural-key graph dump equivalence (`nodes` + `edges`) vs local SQLite.
      const localNodes = (
        raw
          .prepare(
            'SELECT kind, name, file_path, start_line, end_line FROM nodes ORDER BY file_path, start_line, kind, name'
          )
          .all() as Array<Record<string, unknown>>
      ).map((r) => JSON.stringify(r));
      const localEdges = (
        raw
          .prepare(
            "SELECT s.file_path || ':' || s.name AS src, t.file_path || ':' || t.name AS tgt, e.kind AS kind, e.line AS line, COALESCE(e.provenance,'') AS prov FROM edges e JOIN nodes s ON s.id=e.source JOIN nodes t ON t.id=e.target ORDER BY src, tgt, kind, line, prov"
          )
          .all() as Array<Record<string, unknown>>
      ).map((r) => JSON.stringify(r));

      const gStore = SpannerStore.open(pgGraphConfig(graphDb));
      try {
        const pgDump = await gStore.dumpGraphForVerification();
        expect(pgDump.nodes, `${label}: natural-key nodes`).toEqual(localNodes);
        expect(pgDump.edges, `${label}: natural-key edges`).toEqual(localEdges);
      } finally {
        await gStore.close();
      }

      // 4. Sampled row-level equality across all six data-plane tables.
      await sampledRowOracle({
        localDbPath: path.join(dir, '.spannercg', 'spannercg.db'),
        gq: createRowOracleQueryFn(oraclePool, graphDb),
        rq: createRowOracleQueryFn(oraclePool, regSchemaName),
        repoId: REPO,
        extractorVersion: EXTRACTOR_VERSION,
        n: 50,
        seed: 20260818 + hopIndex,
      });
    }

    async function hop(label: string): Promise<void> {
      const r = await cg.sync({ scipIndexPath: scip });
      expect(r.filesChecked, `${label}: sync ran`).toBeGreaterThan(0);
      await cg.pushToSpanner();
      await assertAligned(label);
    }

    async function registryContents(rDb: string) {
      const qReg = quotePgSchema(toPgRegistrySchema(rDb));
      const receipts = (
        await oraclePool.query<{ file_path: string; fingerprint: string }>(
          `SELECT file_path, fingerprint
           FROM ${qReg}.registry_files
           WHERE repo_id = $1
           ORDER BY file_path ASC`,
          [REPO]
        )
      ).rows;
      const defs = (
        await oraclePool.query<{
          file_path: string;
          symbol_hash_hex: string;
          symbol_norm: string;
          symbol_full: string;
          node_id: string;
          kind: string | null;
        }>(
          `SELECT file_path,
                  encode(symbol_hash, 'hex') AS symbol_hash_hex,
                  symbol_norm,
                  symbol_full,
                  node_id,
                  kind
           FROM ${qReg}.symbol_defs
           WHERE repo_id = $1
           ORDER BY file_path ASC, symbol_full ASC`,
          [REPO]
        )
      ).rows;
      const refs = (
        await oraclePool.query<{
          file_path: string;
          symbol_hash_hex: string;
          symbol_norm: string;
          edge_kind: string;
          occ_count: number;
          first_line: number | null;
        }>(
          `SELECT file_path,
                  encode(symbol_hash, 'hex') AS symbol_hash_hex,
                  symbol_norm,
                  edge_kind,
                  occ_count,
                  first_line
           FROM ${qReg}.symbol_refs
           WHERE repo_id = $1
           ORDER BY file_path ASC, symbol_norm ASC, edge_kind ASC`,
          [REPO]
        )
      ).rows;
      return { receipts, defs, refs };
    }

    async function graphSnapshot(gDb: string) {
      const qGraph = quotePgSchema(gDb);
      const counts = (
        await oraclePool.query<{ n: number; e: number; f: number; u: number }>(
          `SELECT
             (SELECT COUNT(*) FROM ${qGraph}.nodes) AS n,
             (SELECT COUNT(*) FROM ${qGraph}.edges) AS e,
             (SELECT COUNT(*) FROM ${qGraph}.files) AS f,
             (SELECT COUNT(*) FROM ${qGraph}.unresolved_refs) AS u`
        )
      ).rows[0]!;
      const files = (
        await oraclePool.query<{
          path: string;
          content_hash: string;
          scip_doc_hash: string | null;
          language: string;
        }>(
          `SELECT path, content_hash, scip_doc_hash, language
           FROM ${qGraph}.files
           ORDER BY path ASC`
        )
      ).rows;
      const gStore = SpannerStore.open(pgGraphConfig(gDb));
      try {
        const dump = await gStore.dumpGraphForVerification();
        return { counts, files, dump };
      } finally {
        await gStore.close();
      }
    }

    try {
      await cg.indexAll({ scipIndexPath: scip });
      await cg.pushToSpanner();
      await assertAligned('hop0');

      // Hop 1 (week 1): ADD c.ts calling beta; regenerate SCIP corpus.
      fs.writeFileSync(
        path.join(dir, 'c.ts'),
        "import { beta } from './b';\nexport function gamma(): number {\n  return beta();\n}\n"
      );
      commit('week 1: add c.ts');
      scip = writeCorpus(dir, {
        'a.ts': { fn: 'alpha', line: 0 },
        'b.ts': { fn: 'beta', line: 1, calls: [{ sym: sym('a.ts', 'alpha'), line: 2 }] },
        'c.ts': { fn: 'gamma', line: 1, calls: [{ sym: sym('b.ts', 'beta'), line: 2 }] },
      });
      await hop('hop1');

      // Hop 2 (week 2): comment-only touch of a.ts, STALE artifact (no regeneration — gate no-op).
      fs.appendFileSync(path.join(dir, 'a.ts'), '// weekly note\n');
      commit('week 2: comment touch');
      await hop('hop2');

      // Hop 3 (week 3): signature-shift alpha (+3 lines -> unbind), REMOVE c.ts; regenerate corpus.
      fs.writeFileSync(
        path.join(dir, 'a.ts'),
        '// header\n// header\n// header\nexport function alpha(): number {\n  return 2;\n}\n'
      );
      fs.rmSync(path.join(dir, 'c.ts'));
      commit('week 3: shift alpha, remove c.ts');
      scip = writeCorpus(dir, {
        'a.ts': { fn: 'alpha', line: 3 },
        'b.ts': { fn: 'beta', line: 1, calls: [{ sym: sym('a.ts', 'alpha'), line: 2 }] },
      });
      await hop('hop3');

      // Hop 4 (week 4): RENAME b.ts -> core.ts; regenerate corpus.
      fs.renameSync(path.join(dir, 'b.ts'), path.join(dir, 'core.ts'));
      commit('week 4: rename b.ts to core.ts');
      scip = writeCorpus(dir, {
        'a.ts': { fn: 'alpha', line: 3 },
        'core.ts': { fn: 'beta', line: 1, calls: [{ sym: sym('a.ts', 'alpha'), line: 2 }] },
      });
      await hop('hop4');

      // Hop 5 (week 5): modify core.ts adding delta() calling alpha; regenerate corpus.
      fs.writeFileSync(
        path.join(dir, 'core.ts'),
        "import { alpha } from './a';\nexport function beta(): number {\n  return alpha();\n}\nexport function delta(): number {\n  return alpha();\n}\n"
      );
      commit('week 5: add delta to core.ts');
      scip = writeCorpus(dir, {
        'a.ts': { fn: 'alpha', line: 3 },
        'core.ts': {
          fn: 'beta',
          line: 1,
          calls: [
            { sym: sym('a.ts', 'alpha'), line: 2 },
            { sym: sym('a.ts', 'alpha'), line: 4 },
          ],
        },
      });
      await hop('hop5');

      // ---- Closing oracle: fresh index+push of the FINAL tree into separate
      // PostgreSQL schemas must match the 5-hop drifted stores 100%. ----
      const refDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-drift-pg-ref-'));
      const refGraphDb = `${graphDb}-ref`;
      const refRegDb = `${regDb}-ref`;
      for (const f of fs.readdirSync(dir)) {
        if (f.endsWith('.ts') || f === 'index.scip') {
          fs.copyFileSync(path.join(dir, f), path.join(refDir, f));
        }
      }
      fs.writeFileSync(path.join(refDir, 'spannercg.json'), JSON.stringify({ repoId: REPO }));
      process.env.SPANNERCG_SPANNER_DATABASE = refGraphDb;
      process.env.SPANNERCG_REGISTRY_DATABASE = refRegDb;
      __clearAttachCachesForTests();

      const rgit = (...args: string[]) => execFileSync('git', args, { cwd: refDir, stdio: 'pipe' });
      rgit('init', '-q');
      rgit('add', '-A');
      rgit('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'final tree');
      const cgRef = await CodeGraph.init(refDir, { index: false });
      try {
        await cgRef.indexAll({ scipIndexPath: path.join(refDir, 'index.scip') });
        await cgRef.pushToSpanner();

        const chainedReg = await registryContents(regDb);
        const freshReg = await registryContents(refRegDb);
        expect(chainedReg.receipts).toEqual(freshReg.receipts);
        expect(chainedReg.defs).toEqual(freshReg.defs);
        expect(chainedReg.refs).toEqual(freshReg.refs);

        const chainedGraph = await graphSnapshot(graphDb);
        const freshGraph = await graphSnapshot(refGraphDb);
        expect(chainedGraph.counts).toEqual(freshGraph.counts);
        expect(chainedGraph.files).toEqual(freshGraph.files);
        expect(chainedGraph.dump.nodes).toEqual(freshGraph.dump.nodes);
        expect(chainedGraph.dump.edges).toEqual(freshGraph.dump.edges);
      } finally {
        cgRef.destroy();
        await dropPair(refGraphDb, refRegDb);
        fs.rmSync(refDir, { recursive: true, force: true });
      }
    } finally {
      for (const k of ENV_KEYS_TO_ISOLATE) {
        const prev = savedEnv[k];
        if (prev === undefined) delete process.env[k];
        else process.env[k] = prev;
      }
      __clearAttachCachesForTests();
      cg.destroy();
      await dropPair(graphDb, regDb);
      await oraclePool.end().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(scratchHome, { recursive: true, force: true });
    }
  }, 420_000);
});

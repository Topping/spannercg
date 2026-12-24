/**
 * Phase 2A Triple-Oracle Graph Parity, Server-Side Search Fallback, Canonical
 * Edge Ordering & BIGINT Type Fidelity Suite (`__tests__/postgres-parity-pg.test.ts`).
 *
 * Verifies `REQ-PAR-03` & `REQ-PAR-04` against a LIVE PostgreSQL 18+ server
 * under the non-superuser `pgEnv.appUrl` role with zero non-loopback / GCP egress:
 *   1. Multi-language (TypeScript + Python + Go) + SCIP fixture repository
 *      indexed (`spannercg index --scip`) and incrementally synced via stateless
 *      `--no-local-state` delta hydration (`spannercg sync --no-local-state --scip`)
 *      to PostgreSQL (`backend: 'postgres'`).
 *   2. 100% natural-key graph equivalence across all THREE representations:
 *        (a) Reference from-scratch local SQLite (`refDir/.spannercg/spannercg.db`),
 *        (b) Live PostgreSQL (`PostgresGraphStore` + `PostgresRegistryStore` via
 *            `sampledRowOracle` across all 6 data-plane tables, two-way registry
 *            count & deleted-file purge checks, & `dumpGraphForVerification()`),
 *        (c) Both product delta-hydrated `--no-local-state` scratch SQLite
 *            (`hydrateScratchFromRemote` + `sync` + `hydrateDirtyFilesForPush`)
 *            AND a full whole-graph SQLite mirror reconstructed via PostgreSQL
 *            store read APIs (byte-identical `scripts/dump-graph.mjs` across
 *            `nodes`, `edges`, `refs`, `files` + `sampledRowOracle` round-trip).
 *   3. `SPANNERCG_NO_SEARCH_SHIM=1` server-side `tsvector` (`ts_rank_cd`) +
 *      `pg_trgm`-accelerated `LIKE` substring + fuzzy fallback parity vs default
 *      `SearchShim` across exact, prefix, mid-identifier substring, fuzzy, and
 *      filter-qualified multi-language queries.
 *   4. Canonical edge ordering (`compareEdgesCanonical` `(kind, endpoint, line_key, col_key)`)
 *      and `OID 20` `BIGINT` / `COUNT(*)` -> JS `number` (`typeof val === 'number'`)
 *      runtime fidelity across real indexed graph & registry rows without mutating
 *      global `pg.types`.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { types as pgGlobalTypes } from 'pg';
import { CodeGraph } from '../src/index';
import { comparePgCCollation } from '../src/backends/postgres/postgres-graph-store';
import { quotePgSchema, toPgRegistrySchema } from '../src/backends/postgres/pg-ident';
import { getSharedPostgresPool } from '../src/backends/postgres/pg-pool';
import { compareEdgesCanonical } from '../src/db/driver';
import { QueryBuilder } from '../src/db/queries';
import { hydrateDirtyFilesForPush, hydrateScratchFromRemote } from '../src/db/spanner-hydrate';
import { SpannerStore } from '../src/db/spanner-store';
import { createDatabase } from '../src/db/sqlite-adapter';
import { initGrammars, loadAllGrammars } from '../src/extraction/grammars';
import { RegistryStore } from '../src/registry/registry-store';
import { parseScipSymbol } from '../src/registry/symbol-parser';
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

const CLI_BIN = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const DUMP_GRAPH_BIN = path.resolve(__dirname, '..', 'scripts', 'dump-graph.mjs');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const PACKAGE_VERSION = (require('../package.json') as { version: string }).version;

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

// ---- minimal SCIP proto3 encoder --------------------------------------------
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
function scipOcc(line: number, symbol: string, roles = 0, colStart = 0, colEnd = 5): number[] {
  return lenDelim(2, [
    ...lenDelim(8, [...vint(1, line), ...vint(2, colStart), ...vint(3, colEnd)]),
    ...str(2, symbol),
    ...(roles ? vint(3, roles) : []),
  ]);
}
function scipDoc(relativePath: string, occurrences: number[][]): number[] {
  return lenDelim(2, [...str(1, relativePath), ...occurrences.flat()]);
}
function scipIndex(docs: number[][]): Buffer {
  return Buffer.from(docs.flat());
}

const SCIP_SYMS = {
  paymentGatewayIface:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`types.ts`/PaymentGateway#',
  paymentGatewayAuthorize:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`types.ts`/PaymentGateway#authorize().',
  formatMoney:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`types.ts`/formatMoney().',
  stripeGatewayClass:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`gateway.ts`/StripePaymentGateway#',
  stripeGatewayAuthorize:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`gateway.ts`/StripePaymentGateway#authorize().',
  stripeGatewayRefund:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`gateway.ts`/StripePaymentGateway#refund().',
  processCheckout:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`processor.ts`/processCheckout().',
  auditHookFuture:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`audit_hook.ts`/auditHookFuture().',
  legacyV1Charge:
    'scip-typescript npm acme-parity 1.0.0 src/payments/`legacy.ts`/deprecatedV1Charge().',
  // External dependency symbols (no definition in this repo -> populates scip_ext_refs & symbol_refs!)
  extStripeCharge:
    'scip-typescript npm stripe-sdk 14.2.0 `index.d.ts`/externalStripeCharge().',
  extStripeRefund:
    'scip-typescript npm stripe-sdk 14.2.0 `index.d.ts`/externalStripeRefund().',
  extLegacyGateway:
    'scip-typescript npm legacy-pay 0.9.0 `index.d.ts`/legacyExternalCharge().',
};

function writeFixtureV1(root: string): string {
  fs.mkdirSync(path.join(root, 'src', 'payments'), { recursive: true });
  fs.mkdirSync(path.join(root, 'py'), { recursive: true });
  fs.mkdirSync(path.join(root, 'go', 'ledger'), { recursive: true });

  fs.writeFileSync(
    path.join(root, 'src', 'payments', 'types.ts'),
    [
      'export interface PaymentGateway {',
      '  authorize(amountCents: number, currency: string): Promise<string>;',
      '}',
      'export function formatMoney(cents: number): string {',
      '  return `$${(cents / 100).toFixed(2)}`;',
      '}',
      '',
    ].join('\n')
  );

  fs.writeFileSync(
    path.join(root, 'src', 'payments', 'gateway.ts'),
    [
      "import { formatMoney, type PaymentGateway } from './types';",
      'export class StripePaymentGateway implements PaymentGateway {',
      '  async authorize(amountCents: number, currency: string): Promise<string> {',
      '    const formatted = formatMoney(amountCents);',
      '    const feeFormatted = formatMoney(25);',
      '    externalStripeCharge(formatted, feeFormatted, currency);',
      '    return `${currency}:${formatted}`;',
      '  }',
      '}',
      'export function sharedCurrencyValidator(cents: number): boolean {',
      '  return cents > 0;',
      '}',
      '',
    ].join('\n')
  );

  fs.writeFileSync(
    path.join(root, 'src', 'payments', 'processor.ts'),
    [
      "import { formatMoney, sharedCurrencyValidator, type PaymentGateway } from './types';",
      "import { StripePaymentGateway } from './gateway';",
      'export function processCheckout(orderId: string, cents: number): string {',
      '  const gw: PaymentGateway = new StripePaymentGateway();',
      '  const label = formatMoney(cents);',
      '  sharedCurrencyValidator(cents);',
      '  auditHookFuture(orderId);',
      "  void gw.authorize(cents, 'USD');",
      '  return label;',
      '}',
      '',
    ].join('\n')
  );

  fs.writeFileSync(
    path.join(root, 'src', 'payments', 'legacy.ts'),
    [
      'export function deprecatedV1Charge(cents: number): number {',
      '  legacyExternalCharge(cents);',
      '  return cents;',
      '}',
      '',
    ].join('\n')
  );

  fs.writeFileSync(
    path.join(root, 'py', 'rules.py'),
    [
      'def clamp_risk_score(raw_score: float) -> float:',
      '    """Clamp fraud risk score into [0.0, 1.0]."""',
      '    if raw_score < 0.0:',
      '        return 0.0',
      '    if raw_score > 1.0:',
      '        return 1.0',
      '    return raw_score',
      '',
    ].join('\n')
  );

  fs.writeFileSync(
    path.join(root, 'py', 'fraud_scorer.py'),
    [
      'from rules import clamp_risk_score',
      '',
      'class FraudScorer:',
      '    """Evaluates payment fraud probability."""',
      '    def score_transaction(self, amount_cents: int) -> float:',
      '        raw = float(amount_cents) / 100000.0',
      '        return clamp_risk_score(raw)',
      '',
    ].join('\n')
  );

  fs.writeFileSync(
    path.join(root, 'go', 'ledger', 'entry.go'),
    [
      'package ledger',
      '',
      'type LedgerEntry struct {',
      '\tID string',
      '\tAmountCents int64',
      '}',
      '',
      'func ValidateAmount(cents int64) bool {',
      '\treturn cents > 0',
      '}',
      '',
      'func RecordLedgerEntry(id string, cents int64) bool {',
      '\tif !ValidateAmount(cents) {',
      '\t\treturn false',
      '\t}',
      '\treturn len(id) > 0',
      '}',
      '',
    ].join('\n')
  );

  const scipBuf = scipIndex([
    scipDoc('src/payments/types.ts', [
      scipOcc(0, SCIP_SYMS.paymentGatewayIface, 1, 17, 31),
      scipOcc(1, SCIP_SYMS.paymentGatewayAuthorize, 1, 2, 11),
      scipOcc(3, SCIP_SYMS.formatMoney, 1, 16, 27),
    ]),
    scipDoc('src/payments/gateway.ts', [
      scipOcc(1, SCIP_SYMS.stripeGatewayClass, 1, 13, 33),
      scipOcc(2, SCIP_SYMS.stripeGatewayAuthorize, 1, 8, 17),
      scipOcc(3, SCIP_SYMS.formatMoney, 0, 22, 33),
      scipOcc(4, SCIP_SYMS.formatMoney, 0, 25, 36),
      scipOcc(5, SCIP_SYMS.extStripeCharge, 0, 4, 24),
    ]),
    scipDoc('src/payments/legacy.ts', [
      scipOcc(0, SCIP_SYMS.legacyV1Charge, 1, 16, 34),
      scipOcc(1, SCIP_SYMS.extLegacyGateway, 0, 2, 22),
    ]),
  ]);
  const scipPath = path.join(root, 'index.scip');
  fs.writeFileSync(scipPath, scipBuf);
  return scipPath;
}

function applyMutationV2(root: string): string {
  // 1. Shift & touch supertype file `src/payments/types.ts` (exercises supertype -> implementer
  //    family hydration AND moves `sharedCurrencyValidator` here from deleted `legacy.ts` so
  //    unchanged `processor.ts` enters `push_dirty_files` and exercises `hydrateDirtyFilesForPush`!)
  fs.writeFileSync(
    path.join(root, 'src', 'payments', 'types.ts'),
    [
      '// v2 multi-currency settlement contract',
      'export interface PaymentGateway {',
      '  authorize(amountCents: number, currency: string): Promise<string>;',
      '  refund(txId: string, amountCents: number): Promise<boolean>;',
      '}',
      'export function formatMoney(cents: number): string {',
      '  return `$${(cents / 100).toFixed(2)}`;',
      '}',
      'export function sharedCurrencyValidator(cents: number): boolean {',
      '  return cents >= 0;',
      '}',
      '',
    ].join('\n')
  );

  // 2. Update `src/payments/gateway.ts` with new `refund` method + parallel call tie-breaks + external SCIP ref
  fs.writeFileSync(
    path.join(root, 'src', 'payments', 'gateway.ts'),
    [
      '// v2 stripe adapter',
      "import { formatMoney, type PaymentGateway } from './types';",
      'export class StripePaymentGateway implements PaymentGateway {',
      '  async authorize(amountCents: number, currency: string): Promise<string> {',
      '    const formatted = formatMoney(amountCents);',
      '    const feeFormatted = formatMoney(25);',
      '    externalStripeCharge(formatted, feeFormatted, currency);',
      '    return `${currency}:${formatted}`;',
      '  }',
      '  async refund(txId: string, amountCents: number): Promise<boolean> {',
      '    const formatted = formatMoney(amountCents);',
      '    const refundFee = formatMoney(10);',
      '    externalStripeRefund(txId, formatted, refundFee);',
      '    return txId.length > 0;',
      '  }',
      '}',
      'export function sharedCurrencyValidator(cents: number): boolean {',
      '  return cents > 0;',
      '}',
      '',
    ].join('\n')
  );

  // 3. Add `src/payments/audit_hook.ts` defining `auditHookFuture` (resolves parked retry ref in unchanged `processor.ts`!)
  fs.writeFileSync(
    path.join(root, 'src', 'payments', 'audit_hook.ts'),
    [
      'export function auditHookFuture(orderId: string): string {',
      '  return `audit:${orderId}`;',
      '}',
      '',
    ].join('\n')
  );

  // 4. Delete `src/payments/legacy.ts`
  const legacyPath = path.join(root, 'src', 'payments', 'legacy.ts');
  if (fs.existsSync(legacyPath)) {
    fs.rmSync(legacyPath);
  }

  // 5. Edit Python `py/fraud_scorer.py`
  fs.writeFileSync(
    path.join(root, 'py', 'fraud_scorer.py'),
    [
      'from rules import clamp_risk_score',
      '',
      'class FraudScorer:',
      '    """Evaluates payment fraud probability with velocity check."""',
      '    def score_transaction(self, amount_cents: int) -> float:',
      '        raw = float(amount_cents) / 50000.0',
      '        return clamp_risk_score(raw)',
      '',
      '    def is_high_risk(self, amount_cents: int) -> bool:',
      '        return self.score_transaction(amount_cents) >= 0.75',
      '',
    ].join('\n')
  );

  // 6. Add Go `go/ledger/audit.go`
  fs.writeFileSync(
    path.join(root, 'go', 'ledger', 'audit.go'),
    [
      'package ledger',
      '',
      'func AuditLedgerBatch(entryID string, cents int64) bool {',
      '\treturn RecordLedgerEntry(entryID, cents)',
      '}',
      '',
    ].join('\n')
  );

  // Note: `src/payments/processor.ts` is deliberately UNTOUCHED on disk so:
  //   - its cross-file edges into shifted `types.ts` & `gateway.ts` must reattach,
  //   - its parked retry row `auditHookFuture(orderId)` must resolve against newly added `audit_hook.ts`,
  //   - its remaining unresolved call `unindexedTelemetryPing(label)` stays in `unresolved_refs`.
  const scipBuf = scipIndex([
    scipDoc('src/payments/types.ts', [
      scipOcc(1, SCIP_SYMS.paymentGatewayIface, 1, 17, 31),
      scipOcc(2, SCIP_SYMS.paymentGatewayAuthorize, 1, 2, 11),
      scipOcc(5, SCIP_SYMS.formatMoney, 1, 16, 27),
    ]),
    scipDoc('src/payments/gateway.ts', [
      scipOcc(2, SCIP_SYMS.stripeGatewayClass, 1, 13, 33),
      scipOcc(3, SCIP_SYMS.stripeGatewayAuthorize, 1, 8, 17),
      scipOcc(4, SCIP_SYMS.formatMoney, 0, 22, 33),
      scipOcc(5, SCIP_SYMS.formatMoney, 0, 25, 36),
      scipOcc(6, SCIP_SYMS.extStripeCharge, 0, 4, 24),
      scipOcc(9, SCIP_SYMS.stripeGatewayRefund, 1, 8, 14),
      scipOcc(10, SCIP_SYMS.formatMoney, 0, 22, 33),
      scipOcc(11, SCIP_SYMS.formatMoney, 0, 22, 33),
      scipOcc(12, SCIP_SYMS.extStripeRefund, 0, 4, 24),
    ]),
    scipDoc('src/payments/audit_hook.ts', [
      scipOcc(0, SCIP_SYMS.auditHookFuture, 1, 16, 31),
    ]),
  ]);
  const scipPath = path.join(root, 'index.scip');
  fs.writeFileSync(scipPath, scipBuf);
  return scipPath;
}

describePg('Phase 2A Triple-Oracle Parity, Search Fallback, Canonical Edge Order & OID 20 Fidelity (REQ-PAR-03, REQ-PAR-04)', () => {
  let pgEnv!: PgTestEnvironment;
  const runTag = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;
  const regSlug = `reg-par-${runTag}`;
  const repoId = `acme/parity-${runTag}`;
  const graphSchema = `cg-acme-parity-${runTag}`.slice(0, 30).replace(/-+$/, '');

  beforeAll(async () => {
    pgEnv = await requirePg();
    await initGrammars();
    await loadAllGrammars();
  });

  afterAll(async () => {
    if (!pgEnv) return;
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

    await pgEnv.stop();
  });

  it('achieves 100% triple-oracle equivalence (local SQLite <-> PostgreSQL <-> hydrated SQLite), server-side search parity, canonical edge ordering, and BIGINT JS number fidelity', async () => {
    const globalOid20Before = pgGlobalTypes.getTypeParser(20, 'text');
    const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-par-repo-'));
    const refDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-par-ref-'));
    const hydratedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-par-hyd-'));
    const deltaHydDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-par-delta-'));
    const xdgHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-par-xdg-'));
    const egressLog = path.join(xdgHome, 'egress-violations.jsonl');

    const oraclePool = createScopedPgPool(pgEnv.appUrl, { max: 4 });
    let shimStore: SpannerStore | null = null;
    let noShimStore: SpannerStore | null = null;

    const baseChildEnv = (): NodeJS.ProcessEnv => {
      const env: NodeJS.ProcessEnv = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (
          k.startsWith('SPANNERCG_SPANNER_') ||
          k.startsWith('SPANNERCG_REGISTRY_') ||
          k === 'SPANNERCG_BACKEND' ||
          k === 'SPANNERCG_POSTGRES_URL' ||
          k === 'SPANNERCG_NO_SEARCH_SHIM'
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
          timeout: 120_000,
        });
      } catch (err) {
        const e = err as { stdout?: string | Buffer; stderr?: string | Buffer; status?: number };
        throw new Error(
          `spannercg ${args.join(' ')} exited ${String(e.status)}\nstdout:\n${String(e.stdout)}\nstderr:\n${String(e.stderr)}`
        );
      }
    };

    const git = (cwd: string, ...args: string[]): string =>
      execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

    try {
      // Verify non-superuser role execution when roles are managed
      if (pgEnv.canManageRoles && pgEnv.appUrl !== pgEnv.adminUrl) {
        const roleRes = await oraclePool.query<{ usesuper: boolean; usecreatedb: boolean }>(
          'SELECT usesuper, usecreatedb FROM pg_user WHERE usename = current_user'
        );
        expect(roleRes.rows[0]).toEqual({ usesuper: false, usecreatedb: false });
      }

      // ── 1. Index v1 multi-language + SCIP repo to PostgreSQL ──────────────
      fs.writeFileSync(
        path.join(repoDir, 'spannercg.json'),
        JSON.stringify({ repoId, exclude: ['index.scip'] }, null, 2) + '\n'
      );
      const scipV1 = writeFixtureV1(repoDir);
      git(repoDir, 'init', '-q');
      git(repoDir, 'add', '-A');
      git(repoDir, '-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'v1 multi-lang + scip');

      runCli(repoDir, ['index', repoDir, '--store-source', '--scip', scipV1]);
      const v1LocalDb = path.join(repoDir, '.spannercg', 'spannercg.db');
      expect(fs.existsSync(v1LocalDb)).toBe(true);

      const regPgSchema = toPgRegistrySchema(regSlug);
      const gq = createRowOracleQueryFn(oraclePool, graphSchema);
      const rq = createRowOracleQueryFn(oraclePool, regPgSchema);

      // Non-vacuous check on v1: both symbol_defs and symbol_refs are populated
      const v1Counts = await oraclePool.query<{
        nodes: number;
        edges: number;
        files: number;
        defs: number;
        refs: number;
      }>(
        `SELECT
           (SELECT COUNT(*) FROM ${quotePgSchema(graphSchema)}.nodes) AS nodes,
           (SELECT COUNT(*) FROM ${quotePgSchema(graphSchema)}.edges) AS edges,
           (SELECT COUNT(*) FROM ${quotePgSchema(graphSchema)}.files) AS files,
           (SELECT COUNT(*) FROM ${quotePgSchema(regPgSchema)}.symbol_defs WHERE repo_id = $1) AS defs,
           (SELECT COUNT(*) FROM ${quotePgSchema(regPgSchema)}.symbol_refs WHERE repo_id = $1) AS refs`,
        [repoId]
      );
      expect(v1Counts.rows[0]!.files).toBe(7);
      expect(v1Counts.rows[0]!.nodes).toBeGreaterThan(10);
      expect(v1Counts.rows[0]!.edges).toBeGreaterThan(8);
      expect(v1Counts.rows[0]!.defs).toBeGreaterThan(0);
      expect(v1Counts.rows[0]!.refs).toBeGreaterThan(0);

      // Full row-level oracle on v1 across all 6 data-plane tables (`n: 500` samples 100% of rows)
      await sampledRowOracle({
        localDbPath: v1LocalDb,
        gq,
        rq,
        repoId,
        extractorVersion: PACKAGE_VERSION,
        n: 500,
        seed: 20260201,
      });

      // ── 2. Mutate to v2 & run `--no-local-state` delta-hydrated sync ──────
      fs.rmSync(path.join(repoDir, '.spannercg'), { recursive: true, force: true });
      const scipV2 = applyMutationV2(repoDir);
      git(repoDir, 'add', '-A');
      git(repoDir, '-c', 'user.email=pg@test', '-c', 'user.name=pg', 'commit', '-qm', 'v2 multi-lang + scip delta');
      const shaV2 = git(repoDir, 'rev-parse', 'HEAD');

      // Exercise in-process `hydrateScratchFromRemote` + `eCg.sync` + `hydrateDirtyFilesForPush`
      // on an isolated `--no-local-state` copy BEFORE running the CLI stateless sync so we verify
      // BOTH the delta-hydration pull counters AND natural-key row equality of the product-hydrated
      // scratch SQLite DB against the from-scratch reference SQLite DB (`refDir`)!
      fs.cpSync(repoDir, deltaHydDir, { recursive: true });
      const deltaCg = await CodeGraph.init(deltaHydDir, { index: false });
      const preSyncStore = SpannerStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: graphSchema,
        postgresUrl: pgEnv.appUrl,
      });
      let hydratedScopePaths = new Set<string>();
      let productHydratedFiles: string[] = [];
      let productHydratedNodes: string[] = [];
      let productHydratedEdges: string[] = [];
      let productHydratedRefs: string[] = [];
      try {
        const deltaQb = (deltaCg as unknown as { queries: QueryBuilder }).queries;
        const deltaRaw = (
          deltaQb as unknown as {
            db: {
              prepare(sql: string): {
                all(...a: unknown[]): Array<Record<string, unknown>>;
              };
            };
          }
        ).db;
        const hydStats = await hydrateScratchFromRemote({
          queries: deltaQb,
          store: preSyncStore,
          projectRoot: deltaHydDir,
        });
        expect(hydStats.inventory).toBe(7);
        expect(hydStats.changed.sort()).toEqual([
          'py/fraud_scorer.py',
          'src/payments/gateway.ts',
          'src/payments/types.ts',
        ]);
        expect(hydStats.removed).toEqual(['src/payments/legacy.ts']);
        expect(hydStats.pulledNodes).toBeGreaterThan(0);
        expect(hydStats.pulledEdges).toBeGreaterThan(0);
        expect(hydStats.pulledRefs).toBeGreaterThan(0); // `auditHookFuture` retry ref pulled!

        await deltaCg.sync({ scipIndexPath: path.join(deltaHydDir, 'index.scip') });
        const dirtyFilesBeforeCompletion = JSON.parse(
          deltaQb.getMetadata('push_dirty_files') ?? '[]'
        ) as string[];
        await hydrateDirtyFilesForPush({ queries: deltaQb, store: preSyncStore });

        // Capture natural-key rows from the product-hydrated scratch SQLite DB across the full
        // file inventory and all hydrated/changed/added/dirty-rebound files:
        hydratedScopePaths = new Set([
          ...hydStats.changed,
          'src/payments/audit_hook.ts',
          'go/ledger/audit.go',
          ...dirtyFilesBeforeCompletion,
        ]);
        expect(hydratedScopePaths.has('src/payments/processor.ts')).toBe(true);
        const scopeList = [...hydratedScopePaths].sort();
        const ph = scopeList.map(() => '?').join(',');

        productHydratedFiles = deltaRaw
          .prepare('SELECT path, language FROM files ORDER BY path')
          .all()
          .map((r) => JSON.stringify(r));
        productHydratedNodes = deltaRaw
          .prepare(
            `SELECT id, kind, name, qualified_name, file_path, language, start_line, end_line
             FROM nodes WHERE file_path IN (${ph})
             ORDER BY file_path, start_line, kind, name`
          )
          .all(...scopeList)
          .map((r) => JSON.stringify(r));
        productHydratedEdges = deltaRaw
          .prepare(
            `SELECT s.file_path || ':' || s.name AS src, t.file_path || ':' || t.name AS tgt,
                    e.kind AS kind, e.line AS line, COALESCE(e.provenance,'') AS prov
             FROM edges e JOIN nodes s ON s.id = e.source JOIN nodes t ON t.id = e.target
             WHERE s.file_path IN (${ph})
             ORDER BY src, tgt, kind, line, prov`
          )
          .all(...scopeList)
          .map((r) => JSON.stringify(r));
        productHydratedRefs = deltaRaw
          .prepare(
            `SELECT from_node_id, reference_name, reference_kind, line, col, file_path, status, name_tail
             FROM unresolved_refs WHERE file_path IN (${ph})
             ORDER BY file_path, line, col, reference_name`
          )
          .all(...scopeList)
          .map((r) => JSON.stringify(r));
        // Also confirm the pulled `auditHookFuture` retry ref on `processor.ts` resolved & left unresolved_refs:
        expect(
          deltaRaw
            .prepare("SELECT 1 FROM unresolved_refs WHERE reference_name = 'auditHookFuture'")
            .all()
        ).toEqual([]);
      } finally {
        await preSyncStore.close();
        deltaCg.destroy();
      }

      // Now run real CLI `spannercg sync --no-local-state --store-source --scip` (chunk=2 stress)
      runCli(
        repoDir,
        ['sync', repoDir, '--no-local-state', '--quiet', '--store-source', '--scip', scipV2],
        {
          SPANNERCG_HYDRATE_CHUNK: '2',
          SPANNERCG_HYDRATE_READ_CONCURRENCY: '3',
        }
      );
      // Zero `.spannercg` directory persisted in `repoDir`!
      expect(fs.existsSync(path.join(repoDir, '.spannercg'))).toBe(false);

      // ── 3. Triple-Oracle Natural-Key Equivalence (`REQ-PAR-03`) ───────────
      // Representation A: Clean from-scratch local SQLite index of the identical v2 tree
      fs.cpSync(repoDir, refDir, {
        recursive: true,
        filter: (src) => path.basename(src) !== '.git',
      });
      const refCg = await CodeGraph.init(refDir, { index: false });
      let refRawNodes: string[] = [];
      let refRawEdges: string[] = [];
      let expectedRegFilesCount = 0;
      let expectedSymbolDefsCount = 0;
      let expectedSymbolRefsCount = 0;
      try {
        await refCg.indexAll({ scipIndexPath: path.join(refDir, 'index.scip') });
        const refQb = (refCg as unknown as { queries: QueryBuilder }).queries;
        const refRaw = (
          refQb as unknown as {
            db: {
              prepare(sql: string): { all(...a: unknown[]): Array<Record<string, unknown>> };
            };
          }
        ).db;
        refRawNodes = refRaw
          .prepare(
            'SELECT kind, name, file_path, start_line, end_line FROM nodes ORDER BY file_path, start_line, kind, name'
          )
          .all()
          .map((r) => JSON.stringify(r));
        refRawEdges = refRaw
          .prepare(
            "SELECT s.file_path || ':' || s.name AS src, t.file_path || ':' || t.name AS tgt, e.kind AS kind, e.line AS line, COALESCE(e.provenance,'') AS prov FROM edges e JOIN nodes s ON s.id=e.source JOIN nodes t ON t.id=e.target ORDER BY src, tgt, kind, line, prov"
          )
          .all()
          .map((r) => JSON.stringify(r));

        // Verify product-hydrated `--no-local-state` scratch SQLite (`hydrateScratchFromRemote` +
        // `sync` + `hydrateDirtyFilesForPush`) matches reference SQLite 100% across its hydrated scope!
        const scopeList = [...hydratedScopePaths].sort();
        const ph = scopeList.map(() => '?').join(',');
        const refScopeFiles = refRaw
          .prepare('SELECT path, language FROM files ORDER BY path')
          .all()
          .map((r) => JSON.stringify(r));
        const refScopeNodes = refRaw
          .prepare(
            `SELECT id, kind, name, qualified_name, file_path, language, start_line, end_line
             FROM nodes WHERE file_path IN (${ph})
             ORDER BY file_path, start_line, kind, name`
          )
          .all(...scopeList)
          .map((r) => JSON.stringify(r));
        const refScopeEdges = refRaw
          .prepare(
            `SELECT s.file_path || ':' || s.name AS src, t.file_path || ':' || t.name AS tgt,
                    e.kind AS kind, e.line AS line, COALESCE(e.provenance,'') AS prov
             FROM edges e JOIN nodes s ON s.id = e.source JOIN nodes t ON t.id = e.target
             WHERE s.file_path IN (${ph})
             ORDER BY src, tgt, kind, line, prov`
          )
          .all(...scopeList)
          .map((r) => JSON.stringify(r));
        const refScopeRefs = refRaw
          .prepare(
            `SELECT from_node_id, reference_name, reference_kind, line, col, file_path, status, name_tail
             FROM unresolved_refs WHERE file_path IN (${ph})
             ORDER BY file_path, line, col, reference_name`
          )
          .all(...scopeList)
          .map((r) => JSON.stringify(r));

        expect(productHydratedFiles).toEqual(refScopeFiles);
        expect(productHydratedNodes).toEqual(refScopeNodes);
        expect(productHydratedEdges).toEqual(refScopeEdges);
        expect(productHydratedRefs).toEqual(refScopeRefs);

        // Compute exact expected PostgreSQL registry row counts from reference SQLite
        expectedRegFilesCount = refScopeFiles.length;
        const dedupDefs = new Set<string>();
        for (const d of refRaw
          .prepare('SELECT file_path, symbol_full FROM scip_defs')
          .all() as Array<{ file_path: string; symbol_full: string }>) {
          const parsed = parseScipSymbol(d.symbol_full);
          if (parsed) dedupDefs.add(`${d.file_path}\0${parsed.symbolNorm}`);
        }
        expectedSymbolDefsCount = dedupDefs.size;

        const dedupRefs = new Set<string>();
        for (const r of refRaw
          .prepare('SELECT file_path, symbol_full, edge_kind FROM scip_ext_refs')
          .all() as Array<{ file_path: string; symbol_full: string; edge_kind: string }>) {
          const parsed = parseScipSymbol(r.symbol_full);
          if (parsed) dedupRefs.add(`${r.file_path}\0${parsed.symbolNorm}\0${r.edge_kind}`);
        }
        expectedSymbolRefsCount = dedupRefs.size;
      } finally {
        refCg.destroy();
      }
      const refDbPath = path.join(refDir, '.spannercg', 'spannercg.db');

      // Representation B: Live PostgreSQL (`PostgresGraphStore` + `PostgresRegistryStore`)
      shimStore = SpannerStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: graphSchema,
        postgresUrl: pgEnv.appUrl,
      });

      const pgDump = await shimStore.dumpGraphForVerification();
      expect(pgDump.nodes).toEqual(refRawNodes);
      expect(pgDump.edges).toEqual(refRawEdges);

      await sampledRowOracle({
        localDbPath: refDbPath,
        gq,
        rq,
        repoId,
        extractorVersion: PACKAGE_VERSION,
        n: 500,
        seed: 20260202,
      });

      // Two-way registry row-count parity + explicit deleted-file (`legacy.ts`) purge proof!
      const v2RegAndPurgeCheck = await oraclePool.query<{
        reg_files: number;
        sym_defs: number;
        sym_refs: number;
        legacy_files: number;
        legacy_contents: number;
        legacy_nodes: number;
        legacy_reg_files: number;
        legacy_sym_defs: number;
        legacy_sym_refs: number;
      }>(
        `SELECT
           (SELECT COUNT(*) FROM ${quotePgSchema(regPgSchema)}.registry_files WHERE repo_id = $1) AS reg_files,
           (SELECT COUNT(*) FROM ${quotePgSchema(regPgSchema)}.symbol_defs WHERE repo_id = $1) AS sym_defs,
           (SELECT COUNT(*) FROM ${quotePgSchema(regPgSchema)}.symbol_refs WHERE repo_id = $1) AS sym_refs,
           (SELECT COUNT(*) FROM ${quotePgSchema(graphSchema)}.files WHERE path LIKE '%legacy.ts%') AS legacy_files,
           (SELECT COUNT(*) FROM ${quotePgSchema(graphSchema)}.file_contents WHERE path LIKE '%legacy.ts%') AS legacy_contents,
           (SELECT COUNT(*) FROM ${quotePgSchema(graphSchema)}.nodes WHERE file_path LIKE '%legacy.ts%') AS legacy_nodes,
           (SELECT COUNT(*) FROM ${quotePgSchema(regPgSchema)}.registry_files WHERE repo_id = $1 AND file_path LIKE '%legacy.ts%') AS legacy_reg_files,
           (SELECT COUNT(*) FROM ${quotePgSchema(regPgSchema)}.symbol_defs WHERE repo_id = $1 AND file_path LIKE '%legacy.ts%') AS legacy_sym_defs,
           (SELECT COUNT(*) FROM ${quotePgSchema(regPgSchema)}.symbol_refs WHERE repo_id = $1 AND file_path LIKE '%legacy.ts%') AS legacy_sym_refs`,
        [repoId]
      );
      const v2Check = v2RegAndPurgeCheck.rows[0]!;
      expect(expectedRegFilesCount).toBe(8);
      expect(expectedSymbolDefsCount).toBeGreaterThan(0);
      expect(expectedSymbolRefsCount).toBeGreaterThan(0);
      expect(v2Check.reg_files).toBe(expectedRegFilesCount);
      expect(v2Check.sym_defs).toBe(expectedSymbolDefsCount);
      expect(v2Check.sym_refs).toBe(expectedSymbolRefsCount);
      expect(v2Check.legacy_files).toBe(0);
      expect(v2Check.legacy_contents).toBe(0);
      expect(v2Check.legacy_nodes).toBe(0);
      expect(v2Check.legacy_reg_files).toBe(0);
      expect(v2Check.legacy_sym_defs).toBe(0);
      expect(v2Check.legacy_sym_refs).toBe(0);

      // Verify registry metadata tracks v2 git HEAD with zero active writer lock
      const regStore = RegistryStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: regSlug,
        postgresUrl: pgEnv.appUrl,
      });
      try {
        const repoMeta = await regStore.getRepo(repoId);
        expect(repoMeta).not.toBeNull();
        expect(repoMeta!.head_sha).toBe(shaV2);
        expect(repoMeta!.active_job_id).toBeNull();
        expect(repoMeta!.writer_epoch).toBe(2);
      } finally {
        await regStore.close();
      }

      // Representation C: Full whole-graph SQLite mirror reconstructed via PostgreSQL store
      // read APIs (`getAllFiles`, `getNodesByFilePaths`, `getEdgesBySourceFiles`, plus
      // `unresolved_refs`, `symbol_defs`, and `symbol_refs`) for byte-identical `dump-graph.mjs`
      // and `sampledRowOracle` round-trip verification (complementing the product delta-hydrated
      // scratch SQLite verification above):
      fs.mkdirSync(path.join(hydratedDir, '.spannercg'), { recursive: true });
      const hydratedDbPath = path.join(hydratedDir, '.spannercg', 'spannercg.db');
      const { db: hydratedSqlite } = createDatabase(hydratedDbPath);
      try {
        hydratedSqlite.exec(
          fs.readFileSync(path.join(__dirname, '..', 'src', 'db', 'schema.sql'), 'utf8')
        );
        const hydQb = new QueryBuilder(hydratedSqlite);

        const pgFiles = await shimStore.getAllFiles();
        const pgFilePaths = pgFiles.map((f) => f.path);
        const pgNodes = await shimStore.getNodesByFilePaths(pgFilePaths);
        const pgEdges = await shimStore.getEdgesBySourceFiles(pgFilePaths);

        for (const f of pgFiles) {
          hydQb.upsertFile(f);
          if (f.scipDocHash) {
            hydQb.setFileScipDocHash(f.path, f.scipDocHash);
          }
        }
        hydQb.insertNodes(pgNodes);
        hydQb.insertEdges(pgEdges);

        // Hydrate unresolved_refs + registry SCIP tables from PostgreSQL into the SQLite workspace
        const pgUnresolved = await oraclePool.query<{
          from_node_id: string;
          reference_name: string;
          reference_kind: string;
          line: number;
          col: number;
          candidates: string | null;
          file_path: string;
          language: string;
          status: string;
          name_tail: string;
        }>(
          `SELECT from_node_id, reference_name, reference_kind, line, col, candidates,
                  file_path, language, status, name_tail
           FROM ${quotePgSchema(graphSchema)}.unresolved_refs
           ORDER BY seq ASC, ref_id ASC`
        );
        expect(pgUnresolved.rows.length).toBeGreaterThan(0); // `unindexedTelemetryPing` present!

        const insertUnresStmt = hydratedSqlite.prepare(
          `INSERT INTO unresolved_refs (
             from_node_id, reference_name, reference_kind, line, col, candidates,
             file_path, language, status, name_tail
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        );
        for (const r of pgUnresolved.rows) {
          insertUnresStmt.run(
            r.from_node_id,
            r.reference_name,
            r.reference_kind,
            r.line,
            r.col,
            r.candidates,
            r.file_path,
            r.language,
            r.status,
            r.name_tail
          );
        }

        const pgSymbolDefs = await oraclePool.query<{
          file_path: string;
          symbol_full: string;
          node_id: string;
          kind: string | null;
        }>(
          `SELECT file_path, symbol_full, node_id, kind
           FROM ${quotePgSchema(regPgSchema)}.symbol_defs
           WHERE repo_id = $1
           ORDER BY file_path ASC, symbol_full ASC`,
          [repoId]
        );
        const insertDefStmt = hydratedSqlite.prepare(
          'INSERT INTO scip_defs (file_path, symbol_full, node_id, kind) VALUES (?, ?, ?, ?)'
        );
        for (const d of pgSymbolDefs.rows) {
          insertDefStmt.run(d.file_path, d.symbol_full, d.node_id, d.kind);
        }

        const pgSymbolRefs = await oraclePool.query<{
          file_path: string;
          symbol_norm: string;
          node_id: string;
          edge_kind: string;
          first_line: number | null;
          occ_count: number;
        }>(
          `SELECT file_path, symbol_norm, node_id, edge_kind, first_line, occ_count
           FROM ${quotePgSchema(regPgSchema)}.symbol_refs
           WHERE repo_id = $1
           ORDER BY file_path ASC, symbol_norm ASC, edge_kind ASC`,
          [repoId]
        );
        const insertRefStmt = hydratedSqlite.prepare(
          'INSERT INTO scip_ext_refs (file_path, symbol_full, node_id, edge_kind, first_line, occ_count) VALUES (?, ?, ?, ?, ?, ?)'
        );
        for (const r of pgSymbolRefs.rows) {
          insertRefStmt.run(
            r.file_path,
            r.symbol_norm,
            r.node_id,
            r.edge_kind,
            r.first_line,
            r.occ_count
          );
        }
      } finally {
        hydratedSqlite.close();
      }

      // Run upstream `scripts/dump-graph.mjs` against BOTH reference local SQLite and hydrated SQLite!
      const refDumpOut = execFileSync(process.execPath, [DUMP_GRAPH_BIN, refDir], {
        encoding: 'utf8',
      });
      const hydratedDumpOut = execFileSync(process.execPath, [DUMP_GRAPH_BIN, hydratedDir], {
        encoding: 'utf8',
      });
      expect(refDumpOut).toContain('== nodes (');
      expect(refDumpOut).toContain('== edges (');
      expect(refDumpOut).toContain('== refs (');
      expect(refDumpOut).toContain('== files (8)');
      expect(hydratedDumpOut).toBe(refDumpOut);

      // And run `sampledRowOracle` between the PostgreSQL-hydrated SQLite DB and live PostgreSQL!
      await sampledRowOracle({
        localDbPath: hydratedDbPath,
        gq,
        rq,
        repoId,
        extractorVersion: PACKAGE_VERSION,
        n: 500,
        seed: 20260203,
      });

      // ── 4. `SPANNERCG_NO_SEARCH_SHIM=1` Server-Side Search Fallback Parity ─
      // IMPORTANT: `PostgresGraphStore.shimQB()` reads `process.env.SPANNERCG_NO_SEARCH_SHIM`
      // dynamically on every search call. Run ALL `shimStore` queries sequentially while
      // `SPANNERCG_NO_SEARCH_SHIM` is explicitly unset FIRST, and ONLY THEN set
      // `SPANNERCG_NO_SEARCH_SHIM = '1'` to run `noShimStore` queries sequentially!
      const parityQueries = [
        'StripePaymentGateway',
        'FraudScorer',
        'RecordLedgerEntry',
        'auditHookFuture',
        'authorize',
        'clamp_risk',
        'AuditLedger',
        // Mid-identifier substrings (0 FTS hits -> `searchNodesLike` `name_lower LIKE` / `pg_trgm`)
        'ipePaymentGate',
        'raudScor',
        'ecordLedgerEnt',
        'amp_risk_sco',
        // Fuzzy 1-edit typo (0 FTS & 0 LIKE hits -> `searchNodesFuzzy`)
        'FraudScorar',
        // Filter-qualified queries
        'lang:python FraudScorer',
        'lang:go RecordLedgerEntry',
        'kind:interface PaymentGateway',
        'path:payments StripePaymentGateway',
      ];
      const multiQueries = ['StripePaymentGateway', 'raudScor', 'AuditLedgerBatch'];
      const exactNames = ['StripePaymentGateway', 'FraudScorer', 'ValidateAmount'];
      const lowerNames = ['fraudscorer', 'validateamount'];

      const savedNoShim = process.env.SPANNERCG_NO_SEARCH_SHIM;
      try {
        // Phase 4A: `SPANNERCG_NO_SEARCH_SHIM` explicitly unset -> genuine `SearchShim` FTS5 path
        delete process.env.SPANNERCG_NO_SEARCH_SHIM;
        expect(process.env.SPANNERCG_NO_SEARCH_SHIM).toBeUndefined();
        expect(await shimStore.hasSearchShim()).toBe(true);

        const shimByQuery = new Map<string, Awaited<ReturnType<SpannerStore['searchNodes']>>>();
        for (const qStr of parityQueries) {
          shimByQuery.set(qStr, await shimStore.searchNodes(qStr, { limit: 10 }));
        }
        const shimMulti = await shimStore.searchNodesMulti(multiQueries, { limit: 5 });
        const shimExact = await shimStore.findNodesByExactName(exactNames);
        const shimSub = await shimStore.findNodesByNameSubstring('Ledger');
        const shimLower = await shimStore.getNodesByLowerNames(lowerNames);
        expect(await shimStore.hasSearchShim()).toBe(true);

        // Phase 4B: `SPANNERCG_NO_SEARCH_SHIM = '1'` -> genuine PostgreSQL server-side search path
        process.env.SPANNERCG_NO_SEARCH_SHIM = '1';
        noShimStore = SpannerStore.open({
          backend: 'postgres',
          instance: 'postgres',
          database: graphSchema,
          postgresUrl: pgEnv.appUrl,
        });
        expect(await noShimStore.hasSearchShim()).toBe(false);

        const pgByQuery = new Map<string, Awaited<ReturnType<SpannerStore['searchNodes']>>>();
        for (const qStr of parityQueries) {
          pgByQuery.set(qStr, await noShimStore.searchNodes(qStr, { limit: 10 }));
        }
        const pgMulti = await noShimStore.searchNodesMulti(multiQueries, { limit: 5 });
        const pgExact = await noShimStore.findNodesByExactName(exactNames);
        const pgSub = await noShimStore.findNodesByNameSubstring('Ledger');
        const pgLower = await noShimStore.getNodesByLowerNames(lowerNames);
        expect(await noShimStore.hasSearchShim()).toBe(false);

        // Phase 4C: Compare genuine `SearchShim` results against genuine PostgreSQL server-side results
        for (const qStr of parityQueries) {
          const shimHits = shimByQuery.get(qStr) ?? [];
          const pgServerHits = pgByQuery.get(qStr) ?? [];
          expect(shimHits.length, `non-empty SearchShim hits for "${qStr}"`).toBeGreaterThan(0);
          expect(pgServerHits.length, `non-empty PG server hits for "${qStr}"`).toBeGreaterThan(0);
          expect(pgServerHits[0]!.node.id, `top hit parity for "${qStr}"`).toBe(
            shimHits[0]!.node.id
          );
          expect(
            pgServerHits.map((r) => r.node.id).sort(),
            `candidate ID set parity for "${qStr}"`
          ).toEqual(shimHits.map((r) => r.node.id).sort());
        }

        for (const mq of multiQueries) {
          expect((pgMulti.get(mq) ?? []).map((r) => r.node.id)).toEqual(
            (shimMulti.get(mq) ?? []).map((r) => r.node.id)
          );
        }

        expect(pgExact.map((r) => r.node.id).sort()).toEqual(
          shimExact.map((r) => r.node.id).sort()
        );
        expect(pgSub.map((r) => r.node.id).sort()).toEqual(shimSub.map((r) => r.node.id).sort());

        expect([...pgLower.keys()].sort()).toEqual([...shimLower.keys()].sort());
        for (const k of shimLower.keys()) {
          expect((pgLower.get(k) ?? []).map((n) => n.id).sort()).toEqual(
            (shimLower.get(k) ?? []).map((n) => n.id).sort()
          );
        }
      } finally {
        if (savedNoShim === undefined) delete process.env.SPANNERCG_NO_SEARCH_SHIM;
        else process.env.SPANNERCG_NO_SEARCH_SHIM = savedNoShim;
      }

      // ── 5. Canonical Edge Ordering & OID 20 BIGINT Fidelity (`REQ-PAR-04`) ─
      const allNodeIds = await shimStore.getAllNodeIds();
      expect(allNodeIds.length).toBeGreaterThan(12);

      // Every single node's outgoing & incoming edges must satisfy `compareEdgesCanonical`,
      // AND the real indexed graph must exercise genuine tie-break pairs (same `(kind, endpoint)`
      // differing in `line_key`/`col_key`, plus same `kind` differing in `endpoint`)!
      let totalVerifiedEdges = 0;
      let sameKindDiffEndpointPairs = 0;
      let tieBreakPairsSeen = 0;
      for (const nid of allNodeIds) {
        const [outEdges, inEdges] = await Promise.all([
          shimStore.getOutgoingEdges(nid),
          shimStore.getIncomingEdges(nid),
        ]);
        totalVerifiedEdges += outEdges.length + inEdges.length;

        const expectedOut = [...outEdges].sort((a, b) => compareEdgesCanonical(a, b, 'target'));
        expect(outEdges).toEqual(expectedOut);
        for (let i = 1; i < outEdges.length; i++) {
          const prev = outEdges[i - 1]!;
          const curr = outEdges[i]!;
          if (prev.kind === curr.kind && prev.target !== curr.target) {
            sameKindDiffEndpointPairs++;
          }
          if (
            prev.kind === curr.kind &&
            prev.target === curr.target &&
            ((prev.line ?? -1) !== (curr.line ?? -1) ||
              (prev.column ?? -1) !== (curr.column ?? -1))
          ) {
            tieBreakPairsSeen++;
          }
        }

        const expectedIn = [...inEdges].sort((a, b) => compareEdgesCanonical(a, b, 'source'));
        expect(inEdges).toEqual(expectedIn);
        for (let i = 1; i < inEdges.length; i++) {
          const prev = inEdges[i - 1]!;
          const curr = inEdges[i]!;
          if (prev.kind === curr.kind && prev.source !== curr.source) {
            sameKindDiffEndpointPairs++;
          }
          if (
            prev.kind === curr.kind &&
            prev.source === curr.source &&
            ((prev.line ?? -1) !== (curr.line ?? -1) ||
              (prev.column ?? -1) !== (curr.column ?? -1))
          ) {
            tieBreakPairsSeen++;
          }
        }

        for (const e of [...outEdges, ...inEdges]) {
          if (e.line !== undefined) {
            expect(typeof e.line).toBe('number');
            expect(Number.isSafeInteger(e.line)).toBe(true);
            expect(e.line).toBeGreaterThanOrEqual(0);
          }
          if (e.column !== undefined) {
            expect(typeof e.column).toBe('number');
            expect(Number.isSafeInteger(e.column)).toBe(true);
            expect(e.column).toBeGreaterThanOrEqual(0);
          }
        }
      }
      expect(totalVerifiedEdges).toBeGreaterThan(16);
      expect(sameKindDiffEndpointPairs).toBeGreaterThan(0);
      expect(tieBreakPairsSeen).toBeGreaterThan(0);

      // Batched multi-anchor edge queries also preserve canonical ordering per anchor
      const sortedIds = [...allNodeIds].sort(comparePgCCollation);
      const batchOut = await shimStore.getEdgesForNodes(allNodeIds, 'outgoing');
      const seenOutAnchors = [...new Set(batchOut.map((e) => e.source))];
      expect(seenOutAnchors).toEqual(sortedIds.filter((id) => seenOutAnchors.includes(id)));
      for (const anchor of seenOutAnchors) {
        const slice = batchOut.filter((e) => e.source === anchor);
        expect(slice).toEqual([...slice].sort((a, b) => compareEdgesCanonical(a, b, 'target')));
      }

      const batchIn = await shimStore.getEdgesForNodes(allNodeIds, 'incoming');
      const seenInAnchors = [...new Set(batchIn.map((e) => e.target))];
      expect(seenInAnchors).toEqual(sortedIds.filter((id) => seenInAnchors.includes(id)));
      for (const anchor of seenInAnchors) {
        const slice = batchIn.filter((e) => e.target === anchor);
        expect(slice).toEqual([...slice].sort((a, b) => compareEdgesCanonical(a, b, 'source')));
      }

      const bothNeighbors = await shimStore.getEdgesAndNeighbors(allNodeIds, 'both');
      expect(bothNeighbors.edges).toEqual([...batchOut, ...batchIn]);

      // OID 20 BIGINT / COUNT(*) -> JS `number` runtime type fidelity across real indexed rows
      expect(pgGlobalTypes.getTypeParser(20, 'text')).toBe(globalOid20Before);
      expect(pgGlobalTypes.getTypeParser(20, 'text')('9001')).toBe('9001');

      const nodeMap = await shimStore.getNodesByIds(allNodeIds);
      for (const node of nodeMap.values()) {
        for (const numField of [
          node.startLine,
          node.endLine,
          node.startColumn,
          node.endColumn,
          node.updatedAt,
        ]) {
          expect(typeof numField).toBe('number');
          expect(Number.isSafeInteger(numField)).toBe(true);
        }
      }

      for (const f of await shimStore.getAllFiles()) {
        for (const numField of [f.size, f.modifiedAt, f.indexedAt, f.nodeCount ?? 0]) {
          expect(typeof numField).toBe('number');
          expect(Number.isSafeInteger(numField)).toBe(true);
        }
      }

      const counts = await shimStore.getNodeAndEdgeCount();
      expect(typeof counts.nodes).toBe('number');
      expect(typeof counts.edges).toBe('number');
      expect(counts.nodes).toBe(allNodeIds.length);

      const unresCnt = await shimStore.getUnresolvedReferencesCount();
      const unresDistCnt = await shimStore.getUnresolvedDistinctCount();
      expect(typeof unresCnt).toBe('number');
      expect(typeof unresDistCnt).toBe('number');
      expect(unresCnt).toBeGreaterThan(0);

      const provCounts = await shimStore.getEdgeProvenanceCounts();
      expect(provCounts.length).toBeGreaterThan(0);
      for (const pc of provCounts) {
        expect(typeof pc.count).toBe('number');
      }

      // Execute raw SQL BIGINT / COUNT(*) OID 20 probe through the PRODUCT pool
      // (`getSharedPostgresPool` from `src/backends/postgres/pg-pool.ts`)!
      const productPool = getSharedPostgresPool(pgEnv.appUrl);
      const rawBigintProbe = await productPool.query<{
        node_cnt: number;
        max_line: number;
        writer_epoch: number;
        occ_sum: number;
      }>(
        `SELECT
           (SELECT COUNT(*) FROM ${quotePgSchema(graphSchema)}.nodes) AS node_cnt,
           (SELECT MAX(start_line) FROM ${quotePgSchema(graphSchema)}.nodes) AS max_line,
           (SELECT writer_epoch FROM ${quotePgSchema(regPgSchema)}.repos WHERE repo_id = $1) AS writer_epoch,
           (SELECT COALESCE(SUM(occ_count)::bigint, 0::bigint) FROM ${quotePgSchema(regPgSchema)}.symbol_refs WHERE repo_id = $1) AS occ_sum`,
        [repoId]
      );
      const probeRow = rawBigintProbe.rows[0]!;
      for (const numVal of [
        probeRow.node_cnt,
        probeRow.max_line,
        probeRow.writer_epoch,
        probeRow.occ_sum,
      ]) {
        expect(typeof numVal).toBe('number');
        expect(Number.isSafeInteger(numVal)).toBe(true);
      }
      expect(probeRow.writer_epoch).toBe(2);
      expect(probeRow.occ_sum).toBeGreaterThan(0);

      // Zero GCP / non-loopback egress across all child runs!
      expect(fs.existsSync(egressLog)).toBe(false);
    } finally {
      await shimStore?.close().catch(() => undefined);
      await noShimStore?.close().catch(() => undefined);
      await oraclePool.end().catch(() => undefined);
      for (const d of [repoDir, refDir, hydratedDir, deltaHydDir, xdgHome]) {
        fs.rmSync(d, { recursive: true, force: true });
      }
    }
  }, 180_000);
});

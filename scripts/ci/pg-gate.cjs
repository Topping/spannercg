/**
 * Anti-Skip & Per-File Assertion Gate for PostgreSQL Integration Suites (M5).
 *
 * Mirrors `scripts/ci/omni-gate.cjs`: parses Vitest's `--reporter=json` output
 * and fails hard if ANY test was skipped (`pending`), marked `todo`, failed, or
 * if fewer than `EXPECTED_MIN_PG_SUITES` deterministic `*-pg.test.ts` suites ran.
 *
 * Ratchet `EXPECTED_MIN_PG_SUITES` upward as Phases 1-3 port `*-omni.test.ts`
 * suites to `*-pg.test.ts`. Never lower this floor.
 */

'use strict';

const fs = require('fs');
const path = require('path');

// Phase 1C floor: 7 (`harness-smoke-pg.test.ts`, `postgres-pool-pg.test.ts`, `postgres-graph-store-pg.test.ts`,
// `registry-plumbing-pg.test.ts`, `registry-data-plane-pg.test.ts`, `registry-ledger-pg.test.ts`, `phase1-gate-pg.test.ts`).
// Ratchet upward in Phase 2 and Phase 3 as `*-pg.test.ts` suites land.
const EXPECTED_MIN_PG_SUITES = 7;

const reportPath = process.argv[2] || 'pg-results.json';
const mode = process.argv[3] || 'deterministic';

if (!fs.existsSync(reportPath)) {
  throw new Error(`Missing PostgreSQL test JSON report at ${reportPath}`);
}

const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));

if (
  report.success !== true ||
  report.numFailedTests !== 0 ||
  report.numPendingTests !== 0 ||
  report.numTodoTests !== 0 ||
  report.numPassedTests < 1
) {
  throw new Error(
    `PostgreSQL top-level gate failed (${reportPath}): success=${report.success} ` +
      `passed=${report.numPassedTests} failed=${report.numFailedTests} ` +
      `pending(skipped)=${report.numPendingTests} todo=${report.numTodoTests}`
  );
}

if (mode === 'chaos') {
  console.log(
    `PostgreSQL chaos soak passed (${report.numPassedTests} assertions, 0 pending/todo).`
  );
  process.exit(0);
}

const expectedFiles = fs
  .readdirSync(path.join(process.cwd(), '__tests__'))
  .filter((f) => f.endsWith('-pg.test.ts') && f !== 'registry-chaos-pg.test.ts')
  .sort();

if (expectedFiles.length < EXPECTED_MIN_PG_SUITES) {
  throw new Error(
    `Expected >= ${EXPECTED_MIN_PG_SUITES} deterministic *-pg.test.ts files, found ${expectedFiles.length}`
  );
}

const byBase = new Map(
  (report.testResults || []).map((r) => [path.basename(r.name), r])
);

for (const file of expectedFiles) {
  const res = byBase.get(file);
  if (!res) {
    throw new Error(`Missing expected PostgreSQL suite in ${reportPath}: ${file}`);
  }
  const assertions = res.assertionResults || [];
  if (
    res.status !== 'passed' ||
    assertions.length < 1 ||
    !assertions.every((a) => a.status === 'passed')
  ) {
    throw new Error(
      `Per-file PostgreSQL gate failed for ${file}: status=${res.status}, assertions=${assertions.length}`
    );
  }
}

console.log(
  `Verified ${expectedFiles.length} PostgreSQL suites (${report.numPassedTests} assertions passed, 0 skipped/todo).`
);

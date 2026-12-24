#!/usr/bin/env node
/**
 * Context-Clean Verification & Vitest Runner (`scripts/dev/run-quiet.mjs`).
 *
 * Eliminates multi-megabyte Vitest ANSI spinner/pass-line bloat from AI agent
 * context windows:
 *   - On PASS: emits 1 concise summary line per stage (suite/test counts,
 *     coverage summary, upstream LOC budget, elapsed seconds).
 *   - On FAIL: extracts and prints ONLY the failing compiler errors, failing
 *     test file/name + assertion stack traces, or failing coverage threshold
 *     rows, plus the `/tmp/spannercg-*.log` path for deep inspection.
 *
 * Modes:
 *   node scripts/dev/run-quiet.mjs test [...vitestArgs]
 *   node scripts/dev/run-quiet.mjs pg
 *   node scripts/dev/run-quiet.mjs verify-unit
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const VITEST_BIN = path.join(ROOT, 'node_modules', 'vitest', 'vitest.mjs');

function stripAnsi(str) {
  // eslint-disable-next-line no-control-regex
  return str.replace(/\x1B\[[0-9;]*[a-zA-Z]/g, '');
}

function runStep(cmd, args, opts = {}) {
  const t0 = Date.now();
  const res = spawnSync(cmd, args, {
    cwd: ROOT,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    env: {
      ...process.env,
      CI: '1',
      NO_COLOR: '1',
      FORCE_COLOR: '0',
      ...(opts.env || {}),
    },
  });
  const elapsed = ((Date.now() - t0) / 1000).toFixed(1);
  const combined = stripAnsi(`${res.stdout || ''}\n${res.stderr || ''}`).trim();
  if (opts.logFile) {
    fs.writeFileSync(opts.logFile, combined + '\n', 'utf8');
  }
  return {
    status: res.status ?? 1,
    stdout: stripAnsi(res.stdout || '').trim(),
    stderr: stripAnsi(res.stderr || '').trim(),
    combined,
    elapsed,
  };
}

function extractCoverageSummary(output) {
  const lines = output.split('\n');
  const allFilesLine = lines.find((l) => /^All files\s+\|/.test(l.trim()));
  if (!allFilesLine) return null;
  const cols = allFilesLine.split('|').map((c) => c.trim());
  // cols: ['All files', '% Stmts', '% Branch', '% Funcs', '% Lines', ...]
  if (cols.length >= 5) {
    return `coverage ${cols[4]}% lines / ${cols[2]}% branches / ${cols[3]}% funcs`;
  }
  return allFilesLine.trim();
}

function formatVitestFailures(jsonPath, rawOutput, logFile) {
  const out = [];
  if (fs.existsSync(jsonPath)) {
    try {
      const report = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
      const failedSuites = (report.testResults || []).filter((s) => s.status === 'failed');
      for (const suite of failedSuites) {
        const relName = path.relative(ROOT, suite.name || '');
        const failedAssertions = (suite.assertionResults || []).filter(
          (a) => a.status === 'failed'
        );
        if (failedAssertions.length === 0 && suite.message) {
          out.push(`FAIL ${relName}\n${suite.message.slice(0, 3000)}`);
        }
        for (const a of failedAssertions) {
          const msg = (a.failureMessages || []).join('\n').slice(0, 3000);
          out.push(`FAIL ${relName} > ${a.fullName || a.title}\n${msg}`);
        }
      }
    } catch {
      /* fall through to raw tail */
    }
  }

  // Also capture any v8 coverage threshold errors or unhandled errors
  const covErrors = rawOutput
    .split('\n')
    .filter((l) => /ERROR:\s*Coverage|does not meet.*threshold/i.test(l));
  if (covErrors.length > 0) {
    out.push('Coverage threshold violations:\n  ' + covErrors.join('\n  '));
  }

  if (out.length === 0) {
    const tail = rawOutput.split('\n').slice(-60).join('\n');
    out.push(tail || '(no output captured)');
  }

  out.push(`Full raw test log: ${logFile}`);
  return out.join('\n\n');
}

function runQuietVitest(label, vitestArgs, opts = {}) {
  let explicitJsonArg = null;
  const filteredArgs = [];
  for (const arg of vitestArgs) {
    if (arg.startsWith('--outputFile.json=')) {
      explicitJsonArg = arg.slice('--outputFile.json='.length);
    } else {
      filteredArgs.push(arg);
    }
  }
  const keepJson = Boolean(opts.keepJson || explicitJsonArg);
  const jsonPath = explicitJsonArg
    ? path.resolve(ROOT, explicitJsonArg)
    : opts.jsonOutputFile ||
      path.join(os.tmpdir(), `spannercg-vitest-${process.pid}-${Date.now()}.json`);
  // Unlink any pre-existing report file before running Vitest so stale JSON from an
  // earlier run can never be consumed by downstream gates if Vitest crashes early.
  fs.rmSync(jsonPath, { force: true });
  const logFile = opts.logFile || path.join(os.tmpdir(), `spannercg-${label.replace(/[^a-z0-9]+/gi, '-')}.log`);

  const args = [
    VITEST_BIN,
    'run',
    '--silent',
    '--hideSkippedTests',
    '--reporter=default',
    '--reporter=json',
    `--outputFile.json=${jsonPath}`,
    ...filteredArgs,
  ];

  const res = runStep(process.execPath, args, { env: opts.env, logFile });

  if (res.status !== 0) {
    console.error(`[${label}] FAIL (${res.elapsed}s)`);
    console.error(formatVitestFailures(jsonPath, res.combined, logFile));
    if (!keepJson && fs.existsSync(jsonPath)) {
      fs.rmSync(jsonPath, { force: true });
    }
    process.exit(res.status);
  }

  let summary = `${res.elapsed}s`;
  if (fs.existsSync(jsonPath)) {
    try {
      const report = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
      const cov = extractCoverageSummary(res.combined);
      summary = [
        `${report.numPassedTestSuites} suites`,
        `${report.numPassedTests} passed`,
        report.numPendingTests ? `${report.numPendingTests} skipped` : null,
        cov,
        `${res.elapsed}s`,
      ]
        .filter(Boolean)
        .join(', ');
    } catch {
      /* keep elapsed summary */
    }
    if (!keepJson) {
      fs.rmSync(jsonPath, { force: true });
    }
  }

  console.log(`[${label}] PASS (${summary})`);
}

const mode = process.argv[2] || 'test';
const extraArgs = process.argv.slice(3);

if (mode === 'test') {
  runQuietVitest('test:quiet', extraArgs);
} else if (mode === 'pg') {
  const pgDir = path.join(ROOT, '__tests__');
  const pgFiles = fs
    .readdirSync(pgDir)
    .filter((f) => f.endsWith('-pg.test.ts') && f !== 'registry-chaos-pg.test.ts')
    .sort()
    .map((f) => path.join('__tests__', f));

  if (pgFiles.length === 0) {
    console.error('[test:pg] FAIL: No __tests__/*-pg.test.ts files found');
    process.exit(1);
  }

  const pgReportPath = path.join(ROOT, 'pg-results.json');
  runQuietVitest(
    'test:pg',
    [
      ...pgFiles,
      '--fileParallelism=false',
      '--maxWorkers=1',
      '--testTimeout=120000',
      '--hookTimeout=180000',
      ...extraArgs,
    ],
    {
      jsonOutputFile: pgReportPath,
      keepJson: true,
      logFile: path.join(os.tmpdir(), 'spannercg-test-pg.log'),
      env: { SPANNERCG_PG_REQUIRED: '1' },
    }
  );
} else if (mode === 'verify-unit') {
  // Stage 1: Build
  const buildLog = path.join(os.tmpdir(), 'spannercg-build.log');
  const buildRes = runStep('npm', ['run', 'build'], { logFile: buildLog });
  if (buildRes.status !== 0) {
    console.error(`[1/3 build] FAIL (${buildRes.elapsed}s)\n${buildRes.combined}\nFull log: ${buildLog}`);
    process.exit(buildRes.status);
  }
  console.log(`[1/3 build] PASS (${buildRes.elapsed}s)`);

  // Stage 2: Upstream diff budget
  const diffRes = runStep(process.execPath, [
    path.join(ROOT, 'scripts', 'ci', 'check-upstream-diff.mjs'),
  ]);
  if (diffRes.status !== 0) {
    console.error(`[2/3 check:diff] FAIL\n${diffRes.combined}`);
    process.exit(diffRes.status);
  }
  const budgetLine =
    diffRes.stdout.split('\n').find((l) => l.includes('Upstream touchpoint budget:')) ||
    'budget ok';
  console.log(`[2/3 check:diff] PASS (${budgetLine.replace(/^\[check-upstream-diff\]\s*/, '')})`);

  // Stage 3: Full unit + coverage suite
  runQuietVitest('3/3 unit+coverage', ['--coverage', '--maxWorkers=2', '--minWorkers=1'], {
    logFile: path.join(os.tmpdir(), 'spannercg-unit-coverage.log'),
  });
} else {
  console.error(`Unknown run-quiet mode "${mode}" (expected: test | pg | verify-unit)`);
  process.exit(2);
}

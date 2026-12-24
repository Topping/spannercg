/**
 * Additive Static Architecture & Security Guards for the PostgreSQL Fork (M3).
 *
 * Kept strictly separate from `__tests__/architecture-guards.test.ts` so
 * upstream's own architecture guard file stays 100% unmodified (`REQ-ISO-02`).
 */

import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';

const ROOT_DIR = path.resolve(__dirname, '..');
const SRC_DIR = path.join(ROOT_DIR, 'src');
const PG_BACKEND_DIR = path.join(SRC_DIR, 'backends', 'postgres');
const TESTS_DIR = path.join(ROOT_DIR, '__tests__');

function walkFiles(dir: string, suffix = '.ts'): string[] {
  if (!fs.existsSync(dir)) return [];
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, suffix));
    } else if (entry.isFile() && entry.name.endsWith(suffix)) {
      out.push(full);
    }
  }
  return out.sort();
}

function rel(filePath: string): string {
  return path.relative(ROOT_DIR, filePath).replace(/\\/g, '/');
}

function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
}

describe('PostgreSQL fork architecture & security guards', () => {
  const srcFiles = walkFiles(SRC_DIR, '.ts');
  const pgBackendFiles = walkFiles(PG_BACKEND_DIR, '.ts');
  const testFiles = walkFiles(TESTS_DIR, '.ts');

  it('REQ-ISO-03 & REQ-ISO-04: preserves @google-cloud/spannercg identity, pure-JS pg dependency, and bans pg-native', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf-8'));
    expect(pkg.name).toBe('@google-cloud/spannercg');
    expect(pkg.bin?.spannercg).toBe('./dist/bin/codegraph.js');
    expect(pkg.dependencies?.pg).toBeDefined();
    expect(pkg.devDependencies?.['@types/pg']).toBeDefined();
    expect(pkg.dependencies?.['pg-native']).toBeUndefined();
    expect(pkg.optionalDependencies?.['pg-native']).toBeUndefined();
    expect(pkg.devDependencies?.['pg-native']).toBeUndefined();

    const lockRaw = fs.readFileSync(path.join(ROOT_DIR, 'package-lock.json'), 'utf-8');
    expect(lockRaw).not.toContain('"node_modules/pg-native"');
  });

  it('REQ-ISO-04: only src/backends/postgres/pg-pool.ts may import pg inside src/', () => {
    const violations: string[] = [];
    for (const file of srcFiles) {
      const r = rel(file);
      if (r === 'src/backends/postgres/pg-pool.ts') continue;
      const code = stripComments(fs.readFileSync(file, 'utf-8'));
      if (
        /from\s+['"]pg['"]/.test(code) ||
        /require\s*\(\s*['"]pg['"]\s*\)/.test(code)
      ) {
        violations.push(r);
      }
    }
    expect(violations).toEqual([]);
  });

  it('REQ-SEC-03: Postgres backend and setup files have zero Spanner SDK, spanner-client, or gcloud imports/calls', () => {
    const targets = [...pgBackendFiles];
    const setupPg = path.join(SRC_DIR, 'setup', 'postgres.ts');
    if (fs.existsSync(setupPg)) targets.push(setupPg);

    const violations: string[] = [];
    for (const file of targets) {
      const r = rel(file);
      const code = stripComments(fs.readFileSync(file, 'utf-8'));
      if (
        /from\s+['"]@google-cloud\/spanner['"]/.test(code) ||
        /spanner-client/.test(code) ||
        /from\s+['"][./]*gcloud['"]/.test(code) ||
        /\bexecGcloud\b|\bnew\s+Gcloud\b/.test(code)
      ) {
        violations.push(r);
      }
    }
    expect(violations).toEqual([]);
  });

  it('REQ-AWS-02: Postgres backend never uses session-pinning SET search_path (breaks PgBouncer / AWS RDS Proxy transaction mode)', () => {
    const violations: string[] = [];
    for (const file of pgBackendFiles) {
      const r = rel(file);
      const code = stripComments(fs.readFileSync(file, 'utf-8'));
      // Ban `SET search_path` (session-scoped); explicit `"schema".table` qualification is required.
      if (/\bSET\s+(?:SESSION\s+)?search_path\b/i.test(code)) {
        violations.push(r);
      }
    }
    expect(violations).toEqual([]);
  });

  it('REQ-SEC-01: SQL template literals in src/backends/postgres/ only interpolate quotePgSchema(...) or quotePgIdent(...)', () => {
    const sqlVerbRe = /\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|CREATE\s+SCHEMA|DROP\s+SCHEMA|CREATE\s+TABLE|CREATE\s+INDEX)\b/i;
    const violations: string[] = [];

    for (const file of pgBackendFiles) {
      const r = rel(file);
      if (r === 'src/backends/postgres/pg-ident.ts') continue;
      const code = stripComments(fs.readFileSync(file, 'utf-8'));
      const tplMatches = code.matchAll(/`([\s\S]*?)`/g);
      for (const m of tplMatches) {
        const body = m[1] ?? '';
        if (!sqlVerbRe.test(body)) continue;
        for (const interp of body.matchAll(/\$\{([^}]+)\}/g)) {
          const expr = (interp[1] ?? '').trim();
          if (!/^(?:quotePgSchema|quotePgIdent|this\.quotedSchema|quotedSchema|regSchema|graphSchema)\b/.test(expr)) {
            violations.push(`${r}: unguarded SQL template interpolation \${${expr}}`);
          }
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it('REQ-PAR-05: store write modules never issue non-idempotent INSERT INTO (except append-only job_events)', () => {
    const storeFiles = [
      path.join(PG_BACKEND_DIR, 'postgres-graph-store.ts'),
      path.join(PG_BACKEND_DIR, 'postgres-registry-store.ts'),
    ].filter((f) => fs.existsSync(f));

    const violations: string[] = [];
    for (const file of storeFiles) {
      const r = rel(file);
      const code = stripComments(fs.readFileSync(file, 'utf-8'));
      for (const m of code.matchAll(/`([\s\S]*?)`/g)) {
        const sql = m[1] ?? '';
        if (/\bINSERT\s+INTO\b/i.test(sql) && !/\bjob_events\b/i.test(sql)) {
          if (!/\bON\s+CONFLICT\b/i.test(sql)) {
            violations.push(`${r}: non-idempotent INSERT INTO missing ON CONFLICT`);
          }
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it('REQ-SEC-03: __tests__/*-pg.test.ts suites contain zero silent early-return skips, .skip, .todo, or .only', () => {
    const pgTests = testFiles.filter((f) => f.endsWith('-pg.test.ts'));
    expect(pgTests.length).toBeGreaterThanOrEqual(1);

    const violations: string[] = [];
    for (const file of pgTests) {
      const r = rel(file);
      const lines = stripComments(fs.readFileSync(file, 'utf-8')).split('\n');
      lines.forEach((line, idx) => {
        if (
          /if\s*\(\s*!\s*(?:pgUp|omniUp|up|dbUp)\s*\)\s*return\b/.test(line) ||
          /function\s+(?:endpointUp|pgUp)\b/.test(line) ||
          /\b(?:it|test|describe)\.(?:skip|todo|only)\s*\(/.test(line)
        ) {
          violations.push(`${r}:${idx + 1}: ${line.trim()}`);
        }
      });
    }
    expect(violations).toEqual([]);
  });

  it('maintains required AI harness specs, guard scripts, CI workflows, and npm verification commands', () => {
    const requiredPaths = [
      'AGENTS.md',
      'CLAUDE.md',
      'src/backends/postgres/AGENTS.md',
      'docs/postgres/REQUIREMENTS.md',
      'docs/postgres/ARCHITECTURE.md',
      'docs/postgres/UPSTREAM_SYNC_PLAYBOOK.md',
      'docs/postgres/IMPLEMENTATION_TRACKER.md',
      'scripts/ci/check-upstream-diff.mjs',
      'scripts/ci/pg-gate.cjs',
      'scripts/dev/bootstrap-check.sh',
      'scripts/dev/install-hooks.sh',
      '__tests__/helpers/pg-test-env.ts',
      '.github/workflows/postgres-ci.yml',
      '.github/workflows/upstream-sync.yml',
    ];
    const missing = requiredPaths.filter((p) => !fs.existsSync(path.join(ROOT_DIR, p)));
    expect(missing).toEqual([]);

    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf-8'));
    expect(pkg.scripts?.['check:diff']).toContain('scripts/ci/check-upstream-diff.mjs');
    expect(pkg.scripts?.['test:pg']).toContain('scripts/ci/pg-gate.cjs');
    expect(pkg.scripts?.['verify:fork']).toContain('test:pg');
  });

  it('REQ-ISO-01 & REQ-ISO-02: upstream touchpoint allowlist, npm package lock, coverage floor, and <= 120 LOC diff budget hold', async () => {
    const modPath = path.join(ROOT_DIR, 'scripts', 'ci', 'check-upstream-diff.mjs');
    const {
      checkUpstreamDiff,
      MAX_UPSTREAM_ADDED_LOC,
      ALLOWED_UPSTREAM_TOUCHPOINTS,
      ALLOWED_EXTRA_RUNTIME_DEPS,
      ALLOWED_EXTRA_DEV_DEPS,
    } = await import(modPath);

    // Cross-pin guardrail constants so an agent cannot silently widen the allowlist or budget
    expect(MAX_UPSTREAM_ADDED_LOC).toBe(120);
    expect([...ALLOWED_UPSTREAM_TOUCHPOINTS].sort()).toEqual([
      '.gitignore',
      'package-lock.json',
      'package.json',
      'src/bin/codegraph.ts',
      'src/db/connection-profile.ts',
      'src/db/spanner-preflight.ts',
      'src/db/spanner-store.ts',
      'src/registry/job-ledger.ts',
      'src/registry/registry-store.ts',
      'src/setup/global-config.ts',
      'vitest.config.ts',
    ]);
    expect([...ALLOWED_EXTRA_RUNTIME_DEPS]).toEqual(['pg']);
    expect([...ALLOWED_EXTRA_DEV_DEPS]).toEqual(['@types/pg']);

    // Cross-pin install-script lock in package-lock.json (zero new native C++ addons beyond upstream baseline)
    const lock = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package-lock.json'), 'utf-8'));
    const pgInstallScriptPkgs = Object.entries(lock.packages ?? {})
      .filter(
        ([pkgPath, meta]) =>
          /^node_modules\/pg(?:-|$)/.test(pkgPath) &&
          Boolean((meta as { hasInstallScript?: boolean })?.hasInstallScript)
      )
      .map(([pkgPath]) => pkgPath);
    expect(pgInstallScriptPkgs).toEqual([]);

    const result = checkUpstreamDiff({ allowMissingUpstream: true });
    if (!result.skipped) {
      expect(result.violations).toEqual([]);
      expect(result.totalAddedLoc).toBeLessThanOrEqual(result.maxAllowedLoc);
    }
  });
});

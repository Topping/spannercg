#!/usr/bin/env node
/**
 * Mechanical Upstream Isolation & Diff-Budget Guard (REQ-ISO-01, REQ-ISO-02).
 *
 * Compares the current working tree + HEAD against `merge-base(HEAD, upstream/main)`
 * and enforces:
 *   1. Fork-owned new files only appear in designated fork directories/paths.
 *   2. Existing upstream files are NEVER modified or deleted unless they are in
 *      the explicit choke-point allowlist (`ALLOWED_UPSTREAM_TOUCHPOINTS`).
 *   3. Total added/modified lines across allowlisted upstream files (excluding
 *      `package-lock.json`) never exceeds `MAX_UPSTREAM_ADDED_LOC` (120 LOC).
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

export const MAX_UPSTREAM_ADDED_LOC = 120;

/**
 * Upstream-tracked files permitted to have surgical hooks (`REQ-ISO-01`), mapped
 * to their strict per-file added-LOC ceiling so no single choke point can absorb
 * inline backend business logic instead of delegating to `src/backends/postgres/`.
 */
export const PER_FILE_MAX_ADDED_LOC = Object.freeze({
  '.gitignore': 8,
  'package.json': 15,
  'package-lock.json': Infinity,
  'vitest.config.ts': 5,
  'src/db/connection-profile.ts': 55,
  'src/setup/global-config.ts': 25,
  'src/db/spanner-store.ts': 15,
  'src/registry/registry-store.ts': 15,
  'src/registry/job-ledger.ts': 20,
  'src/db/spanner-preflight.ts': 20,
  'src/bin/codegraph.ts': 35,
});

export const ALLOWED_UPSTREAM_TOUCHPOINTS = new Set(Object.keys(PER_FILE_MAX_ADDED_LOC));

export const ALLOWED_EXTRA_RUNTIME_DEPS = new Set(['pg']);
export const ALLOWED_EXTRA_DEV_DEPS = new Set(['@types/pg']);

/**
 * Predicate for new files that are 100% owned by the PostgreSQL fork and must
 * not collide with upstream files.
 */
export function isAllowedForkOwnedNewFile(relPath) {
  if (
    relPath === 'AGENTS.md' ||
    relPath === 'CLAUDE.md' ||
    relPath === 'POSTGRES.md' ||
    relPath === 'POSTGRES_FEASIBILITY_STUDY.md' ||
    relPath === 'src/setup/postgres.ts' ||
    relPath === 'scripts/ci/check-upstream-diff.mjs' ||
    relPath === 'scripts/ci/pg-gate.cjs' ||
    relPath === '.github/workflows/upstream-sync.yml'
  ) {
    return true;
  }
  if (
    relPath.startsWith('src/backends/postgres/') ||
    relPath.startsWith('docs/postgres/') ||
    relPath.startsWith('deploy/') ||
    relPath.startsWith('scripts/dev/')
  ) {
    return true;
  }
  if (/^\.github\/workflows\/postgres-[a-z0-9-]+\.yml$/.test(relPath)) {
    return true;
  }
  if (/^__tests__\/(?:[a-z0-9-]+-pg|postgres-[a-z0-9-]+)\.test\.ts$/.test(relPath)) {
    return true;
  }
  if (/^__tests__\/helpers\/pg-[a-z0-9-]+\.ts$/.test(relPath)) {
    return true;
  }
  return false;
}

function git(args, allowFailure = false) {
  try {
    return execFileSync('git', args, {
      cwd: ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch (err) {
    if (allowFailure) return null;
    throw err;
  }
}

export function resolveUpstreamBase(explicitRef) {
  const candidates = [
    explicitRef,
    process.env.UPSTREAM_BASE_REF,
    'refs/remotes/upstream/main',
    'upstream/main',
  ].filter(Boolean);

  for (const ref of candidates) {
    const resolved = git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], true);
    if (resolved) {
      const mergeBase = git(['merge-base', 'HEAD', resolved], true);
      if (mergeBase) return { ref, commit: resolved, mergeBase };
    }
  }
  return null;
}

export function checkUpstreamDiff(opts = {}) {
  const allowMissing = Boolean(opts.allowMissingUpstream);
  const base = resolveUpstreamBase(opts.upstreamRef);
  if (!base) {
    if (allowMissing) {
      return {
        skipped: true,
        reason: 'No upstream/main ref available locally',
        totalAddedLoc: 0,
        touchpoints: [],
        forkFiles: [],
      };
    }
    throw new Error(
      'Cannot resolve `upstream/main`. Add the upstream remote and fetch it first:\n' +
        '  git remote add upstream https://github.com/cloudspannerecosystem/spannercg.git\n' +
        '  git remote set-url --push upstream DISABLED\n' +
        '  git fetch upstream main'
    );
  }

  // Gather files that existed in mergeBase so we reliably distinguish edits to
  // existing upstream files from brand-new fork-owned files.
  const baseTreeRaw = git(['ls-tree', '-r', '--name-only', base.mergeBase]) || '';
  const baseFiles = new Set(baseTreeRaw.split('\n').filter(Boolean));

  // `git diff --numstat <mergeBase>` covers committed changes on HEAD PLUS
  // staged and unstaged modifications to tracked files.
  const numstatRaw = git(['diff', '--numstat', '--no-renames', base.mergeBase]) || '';
  const statusRaw = git(['diff', '--name-status', '--no-renames', base.mergeBase]) || '';
  const untrackedRaw = git(['ls-files', '--others', '--exclude-standard']) || '';

  const statusByFile = new Map();
  for (const line of statusRaw.split('\n').filter(Boolean)) {
    const [status, filePath] = line.split('\t');
    if (status && filePath) statusByFile.set(filePath, status);
  }

  const violations = [];
  const touchpoints = [];
  const forkFiles = [];
  let totalAddedLoc = 0;

  for (const line of numstatRaw.split('\n').filter(Boolean)) {
    const parts = line.split('\t');
    if (parts.length < 3) continue;
    const added = parts[0] === '-' ? 0 : Number(parts[0]);
    const deleted = parts[1] === '-' ? 0 : Number(parts[1]);
    const filePath = parts.slice(2).join('\t');
    const status = statusByFile.get(filePath) || 'M';
    const existedUpstream = baseFiles.has(filePath);

    if (existedUpstream) {
      if (status.startsWith('D')) {
        violations.push(
          `[REQ-ISO-02] Forbidden deletion of upstream file: ${filePath}`
        );
        continue;
      }
      if (!ALLOWED_UPSTREAM_TOUCHPOINTS.has(filePath)) {
        violations.push(
          `[REQ-ISO-01] Forbidden modification to non-allowlisted upstream file: ${filePath} (+${added}/-${deleted})`
        );
        continue;
      }
      const perFileCap = PER_FILE_MAX_ADDED_LOC[filePath];
      if (Number.isFinite(perFileCap) && added > perFileCap) {
        violations.push(
          `[REQ-ISO-01] Per-file diff ceiling exceeded in ${filePath}: +${added} added LOC (max +${perFileCap} LOC; delegate logic into src/backends/postgres/)`
        );
      }
      const countedAdded = filePath === 'package-lock.json' ? 0 : added;
      totalAddedLoc += countedAdded;
      touchpoints.push({ filePath, added, deleted, countedAdded, maxAdded: perFileCap });
    } else {
      if (!isAllowedForkOwnedNewFile(filePath)) {
        violations.push(
          `[REQ-ISO-01] New file "${filePath}" is outside allowed fork-owned paths`
        );
        continue;
      }
      forkFiles.push(filePath);
    }
  }

  for (const filePath of untrackedRaw.split('\n').filter(Boolean)) {
    // Ignore transient Vitest JSON output files if created during test runs
    if (filePath === 'pg-results.json' || filePath === 'pg-chaos-results.json') continue;
    if (!isAllowedForkOwnedNewFile(filePath)) {
      violations.push(
        `[REQ-ISO-01] Untracked new file "${filePath}" is outside allowed fork-owned paths`
      );
    } else if (!forkFiles.includes(filePath)) {
      forkFiles.push(filePath);
    }
  }

  if (totalAddedLoc > MAX_UPSTREAM_ADDED_LOC) {
    violations.push(
      `[REQ-ISO-01] Upstream diff budget exceeded: ${totalAddedLoc} added LOC across allowlisted upstream files (max ${MAX_UPSTREAM_ADDED_LOC} LOC)`
    );
  }

  // Structural npm package & metadata lock against mergeBase:package.json:
  // Blocks adding ANY npm package other than `pg` and `@types/pg`, or mutating
  // upstream dependency versions / package identity fields.
  const basePkgRaw = git(['show', `${base.mergeBase}:package.json`], true);
  if (basePkgRaw && fs.existsSync(path.join(ROOT, 'package.json'))) {
    const basePkg = JSON.parse(basePkgRaw);
    const currPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

    const immutableFields = [
      'name',
      'version',
      'main',
      'types',
      'bin',
      'files',
      'engines',
      'optionalDependencies',
      'peerDependencies',
      'overrides',
      'workspaces',
    ];
    for (const field of immutableFields) {
      if (JSON.stringify(currPkg[field]) !== JSON.stringify(basePkg[field])) {
        violations.push(
          `[REQ-ISO-03] Forbidden modification to package.json "${field}" relative to upstream/main`
        );
      }
    }

    const checkDepMap = (field, allowedExtras) => {
      const baseDeps = basePkg[field] || {};
      const currDeps = currPkg[field] || {};
      for (const [dep, ver] of Object.entries(baseDeps)) {
        if (currDeps[dep] !== ver) {
          violations.push(
            `[REQ-ISO-04] Forbidden change/removal of upstream ${field} "${dep}" (upstream="${ver}", current="${currDeps[dep]}")`
          );
        }
      }
      for (const dep of Object.keys(currDeps)) {
        if (!(dep in baseDeps) && !allowedExtras.has(dep)) {
          violations.push(
            `[REQ-ISO-04] Unauthorized npm package "${dep}" added to package.json ${field} (only ${[...allowedExtras].join(', ')} allowed)`
          );
        }
      }
    };
    checkDepMap('dependencies', ALLOWED_EXTRA_RUNTIME_DEPS);
    checkDepMap('devDependencies', ALLOWED_EXTRA_DEV_DEPS);
  }

  // Structural package-lock.json native-addon / install-script lock against mergeBase:
  const baseLockRaw = git(['show', `${base.mergeBase}:package-lock.json`], true);
  if (baseLockRaw && fs.existsSync(path.join(ROOT, 'package-lock.json'))) {
    const baseLock = JSON.parse(baseLockRaw);
    const currLock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8'));
    const baseInstallPkgs = new Set(
      Object.entries(baseLock.packages || {})
        .filter(([k, v]) => k !== '' && Boolean(v?.hasInstallScript))
        .map(([k]) => k)
    );
    for (const [k, v] of Object.entries(currLock.packages || {})) {
      if (k !== '' && Boolean(v?.hasInstallScript) && !baseInstallPkgs.has(k)) {
        violations.push(
          `[REQ-ISO-04] Forbidden package with install/native-build script in package-lock.json: "${k}"`
        );
      }
    }
  }

  // Structural vitest.config.ts anti-weakening guard:
  const vitestCfgPath = path.join(ROOT, 'vitest.config.ts');
  if (fs.existsSync(vitestCfgPath)) {
    const vcfg = fs.readFileSync(vitestCfgPath, 'utf8');
    if (
      !/perFile:\s*true/.test(vcfg) ||
      !/lines:\s*90\b/.test(vcfg) ||
      !/functions:\s*90\b/.test(vcfg) ||
      !/branches:\s*85\b/.test(vcfg) ||
      !vcfg.includes("'src/backends/postgres/**/*.ts'") ||
      !vcfg.includes("'src/setup/postgres.ts'")
    ) {
      violations.push(
        '[REQ-SEC-03] Forbidden weakening of coverage thresholds or Postgres coverage includes in vitest.config.ts'
      );
    }
  }

  return {
    skipped: false,
    base,
    totalAddedLoc,
    maxAllowedLoc: MAX_UPSTREAM_ADDED_LOC,
    touchpoints: touchpoints.sort((a, b) => a.filePath.localeCompare(b.filePath)),
    forkFiles: forkFiles.sort(),
    violations,
  };
}

const isCliEntry =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isCliEntry) {
  const allowMissingUpstream = process.argv.includes('--allow-missing-upstream');
  const result = checkUpstreamDiff({ allowMissingUpstream });

  if (result.skipped) {
    console.log(`[check-upstream-diff] SKIPPED: ${result.reason}`);
    process.exit(0);
  }

  console.log(
    `[check-upstream-diff] Baseline: ${result.base.ref} @ ${result.base.mergeBase.slice(0, 10)}`
  );
  console.log(
    `[check-upstream-diff] Upstream touchpoint budget: ${result.totalAddedLoc} / ${result.maxAllowedLoc} added LOC (${result.touchpoints.length} / ${ALLOWED_UPSTREAM_TOUCHPOINTS.size} files touched)`
  );
  for (const t of result.touchpoints) {
    const note = t.filePath === 'package-lock.json' ? ' (lockfile exempt from LOC cap)' : '';
    console.log(`  - ${t.filePath}: +${t.added} / -${t.deleted}${note}`);
  }
  console.log(`[check-upstream-diff] Fork-owned additive files: ${result.forkFiles.length}`);

  if (result.violations.length > 0) {
    console.error('\n[check-upstream-diff] FAILED with architecture isolation violations:');
    for (const v of result.violations) {
      console.error(`  ✗ ${v}`);
    }
    process.exit(1);
  }

  console.log('[check-upstream-diff] PASSED.');
}

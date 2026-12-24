#!/usr/bin/env node

/**
 * Copyright 2026 Google LLC
 *
 * Use of this source code is governed by an MIT-style
 * license that can be found in the LICENSE file or at
 * https://opensource.org/licenses/MIT.
 */

/**
 * SpannerCG CLI
 *
 * Command-line interface for SpannerCG code intelligence.
 *
 * Usage:
 *   spannercg                    Run interactive installer (when no args)
 *   spannercg install            Run interactive installer
 *   spannercg uninstall          Remove SpannerCG from your agents
 *   spannercg index [path]       Onboard + fully (re)index a project (bootstraps .spannercg/)
 *   spannercg uninit [path]      Remove SpannerCG from a project
 *   spannercg sync [path]        Sync changes since last index
 *   spannercg status [path]      Show index status
 *   spannercg query <search>     Search for symbols
 *   spannercg files [options]    Show project file structure
 *   spannercg context <task>     Build context for a task
 *   spannercg callers <symbol>   Find what calls a function/method
 *   spannercg callees <symbol>   Find what a function/method calls
 *   spannercg impact <symbol>    Analyze what code is affected by changing a symbol
 *   spannercg affected [files]   Find test files affected by changes
 *   spannercg upgrade [version]  Update SpannerCG to the latest release
 */

// FIRST import, before anything else loads: capture process.ppid while our
// launcher is (almost certainly) still alive. A launcher killed mid-startup
// otherwise blinds the PPID watchdog forever (#1185) — see early-ppid.ts.
import '../mcp/early-ppid';


// Persist V8 compile artifacts across runs (Node ≥22.8). Every invocation —
// and every worker thread, which re-requires the whole extraction module
// graph — skips recompiling unchanged sources. Worth hundreds of ms of
// worker-boot latency per bulk index; harmless no-op when unavailable.
try {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  (require('node:module') as { enableCompileCache?: () => void }).enableCompileCache?.();
} catch { /* cache is best-effort */ }

import { Command, Option } from 'commander';
import { CANCEL as SETUP_CANCEL, type Prompter as SetupPrompter } from '../setup/prompter';
import * as crypto from 'crypto';
import * as os from 'os';
import * as path from 'path';
import * as fs from 'fs';
import { getCodeGraphDir, setCodeGraphDirOverride, hasCodeGraphDirOverride, isInitialized, isSpannerAttachRoot, unsafeIndexRootReason, findNearestCodeGraphRoot, planFrontload, hasStructuralKeyword, extractCodeTokens } from '../directory';
import { extractProseCandidates } from '../search/identifier-segments';
import { detectWorktreeIndexMismatch, worktreeMismatchWarning } from '../sync/worktree';
import { createShimmerProgress } from '../ui/shimmer-progress';
import { getGlyphs } from '../ui/glyphs';
import { ansiColorsEnabled } from '../ui/color';

import {
  buildNodeTooOldBanner,
  buildNodeIncompleteBuildBanner,
  isNodeVersionSupported,
  probeSqliteFts5,
} from './node-version-check';
import { installFatalHandlers } from './fatal-handler';
import { relaunchWithWasmRuntimeFlagsIfNeeded } from '../extraction/wasm-runtime-flags';
import { installCommandSupervision } from './command-supervision';
import { EXTRACTION_VERSION } from '../extraction/extraction-version';

// Decided once, before `--color`/`--no-color` are stripped from argv below
// (#1281). Piped/redirected stdout, NO_COLOR, or --no-color -> plain output.
const COLORS_ENABLED = ansiColorsEnabled();

// Lazy-load heavy modules (CodeGraph, runInstaller) to keep CLI startup fast.
async function loadCodeGraph(): Promise<typeof import('../index')> {
  try {
    return await import('../index');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const [red, reset] = COLORS_ENABLED ? ['\x1b[31m', '\x1b[0m'] : ['', ''];
    console.error(`${red}${getGlyphs().err}${reset} Failed to load SpannerCG modules.`);
    console.error(`\n  Node: ${process.version}  Platform: ${process.platform} ${process.arch}`);
    console.error(`\n  Error: ${msg}`);
    console.error('\n  Try reinstalling with: npm install -g @google-cloud/spannercg\n');
    process.exit(1);
  }
}

// Dynamic import helper — tsc compiles import() to require() in CJS mode,
// which fails for ESM-only packages. This bypasses the transformation.
// eslint-disable-next-line @typescript-eslint/no-implied-eval
const importESM = new Function('specifier', 'return import(specifier)') as
  (specifier: string) => Promise<typeof import('@clack/prompts')>;

// Enforce the supported Node floor (^22.16.0 || >=24.0.0).
// `engines` in package.json only *warns* on install (unless engine-strict), so
// hard-block here to keep users off versions that lack unflagged `node:sqlite`,
// `StatementSync.prototype.iterate`, or SQLite FTS5 (nodejs#57621).
const nodeVersion = process.versions.node;
if (!isNodeVersionSupported(nodeVersion)) {
  process.stderr.write(buildNodeTooOldBanner(nodeVersion) + '\n');
  if (!process.env.SPANNERCG_ALLOW_UNSAFE_NODE) {
    process.exit(1);
  }
  // Override active — banner shown for visibility, continuing.
} else {
  // A version-compliant Node can still be a custom or stripped-down distro
  // build missing required built-in capabilities (observed on a Homebrew 23.x
  // keg). Probe once at startup and fail with an incomplete-build banner
  // rather than claiming the Node version is unsupported or crashing mid-run.
  const probeFailure = probeSqliteFts5();
  if (probeFailure !== null) {
    process.stderr.write(
      buildNodeIncompleteBuildBanner(nodeVersion, probeFailure) + '\n'
    );
    if (!process.env.SPANNERCG_ALLOW_UNSAFE_NODE) {
      process.exit(1);
    }
    // Override active — banner shown for visibility, continuing.
  }
}

// Re-exec with V8's `--liftoff-only` if it isn't already set, so tree-sitter's
// large WASM grammars never hit the turboshaft Zone OOM (`Fatal process out of
// memory: Zone`) on Node >= 22. No-op under the bundled launcher, which already
// passes the flag. Must run before any grammar (in the parse worker, which
// inherits this process's flags) is compiled. See ../extraction/wasm-runtime-flags.
relaunchWithWasmRuntimeFlagsIfNeeded(__filename);

// Last-resort fatal handlers: log a bounded line and exit non-zero. A fault
// that reaches here escaped every boundary, so the process is in an undefined
// state — keeping it alive is what let the detached MCP daemon orphan and pin a
// CPU core with no recovery (#799, #850). Installed before the command branch
// so it also covers a synchronous throw during startup. See ./fatal-handler.
installFatalHandlers();

// Check if running with no arguments - run installer
if (process.argv.length === 2) {
  import('../installer').then(({ runInstaller }) =>
    runInstaller()
  ).catch((err) => {
    console.error('Installation failed:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
} else {
  // Normal CLI flow
  main();
}

function main() {

const program = new Command();
// Unknown commands suggest the nearest real one — e.g. the retired `init`
// points at `index`.
program.showSuggestionAfterError();

// Version from package.json
const packageJson = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf-8')
);

// Make the version trivial to reach. commander's `.version()` (below) wires up
// `--version` and `-V`; intercept the spellings it can't — lowercase `-v` and
// single-dash `-version` — before any parsing. (commander's version short flag
// is the capital `-V`, and its parser rejects a multi-character single-dash
// flag.) The bare `spannercg version` subcommand is registered further down so
// the affordance also shows up in `spannercg --help`.
const firstArg = process.argv[2];
if (firstArg === '-v' || firstArg === '-version') {
  console.log(packageJson.version);
  return;
}

// =============================================================================
// ANSI Color Helpers (avoid chalk ESM issues)
// =============================================================================

// `--color` / `--no-color` are global and position-independent — they were
// already read by ansiColorsEnabled() at module load, so strip them before
// commander parses (a subcommand would otherwise reject the unknown flag).
process.argv = process.argv.filter((a) => a !== '--color' && a !== '--no-color');

const colors = COLORS_ENABLED
  ? {
      reset: '\x1b[0m',
      bold: '\x1b[1m',
      dim: '\x1b[2m',
      red: '\x1b[31m',
      green: '\x1b[32m',
      yellow: '\x1b[33m',
      blue: '\x1b[34m',
      cyan: '\x1b[36m',
      white: '\x1b[37m',
      gray: '\x1b[90m',
    }
  : {
      reset: '',
      bold: '',
      dim: '',
      red: '',
      green: '',
      yellow: '',
      blue: '',
      cyan: '',
      white: '',
      gray: '',
    };

const chalk = {
  bold: (s: string) => `${colors.bold}${s}${colors.reset}`,
  dim: (s: string) => `${colors.dim}${s}${colors.reset}`,
  red: (s: string) => `${colors.red}${s}${colors.reset}`,
  green: (s: string) => `${colors.green}${s}${colors.reset}`,
  yellow: (s: string) => `${colors.yellow}${s}${colors.reset}`,
  blue: (s: string) => `${colors.blue}${s}${colors.reset}`,
  cyan: (s: string) => `${colors.cyan}${s}${colors.reset}`,
  white: (s: string) => `${colors.white}${s}${colors.reset}`,
  gray: (s: string) => `${colors.gray}${s}${colors.reset}`,
};

program
  .name('spannercg')
  .description('Code intelligence and knowledge graph for any codebase, served from Google Cloud Spanner')
  .version(packageJson.version)
  // Parsed manually before commander runs (any argv position works); declared
  // here so they show up in --help. NO_COLOR / FORCE_COLOR env vars are also
  // honored, and piped output defaults to no color (#1281).
  .option('--color', 'force ANSI colors even when stdout is not a TTY')
  .option('--no-color', 'disable ANSI colors (NO_COLOR env is also honored)');

// Anonymous usage telemetry (see TELEMETRY.md): record the invoked subcommand
// NAME only — never arguments or paths. Counts buffer locally; network sends
// piggyback on commands that run long anyway (quick commands only append to
// the local buffer at exit, costing nothing).
// install/uninstall are absent on purpose: the installer flushes at its own
// end, AFTER its consent prompt — a flush here would fire the first-run
// =============================================================================
// Helper Functions
// =============================================================================

/**
 * Resolve project path from argument or current directory
 * Walks up parent directories to find nearest initialized SpannerCG project
 * (must have .spannercg/spannercg.db, not just .spannercg/lessons.db)
 */
function resolveProjectPath(pathArg?: string): string {
  const absolutePath = path.resolve(pathArg || process.cwd());

  // If exact path is initialized (has spannercg.db), use it
  if (isInitialized(absolutePath)) {
    return absolutePath;
  }

  // Walk up to find nearest parent with SpannerCG initialized
  // Note: findNearestCodeGraphRoot finds any .spannercg folder, but we need one with spannercg.db
  let current = absolutePath;
  const root = path.parse(current).root;

  while (current !== root) {
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;

    if (isInitialized(current)) {
      return current;
    }
  }

  // Not found - return original path (will fail later with helpful error)
  return absolutePath;
}

/**
 * Format a number with commas
 */
function formatNumber(n: number): string {
  return n.toLocaleString();
}

/**
 * Format duration in milliseconds to human readable
 */
function formatDuration(ms: number): string {
  if (ms < 1000) {
    return `${ms}ms`;
  }
  const seconds = ms / 1000;
  if (seconds < 60) {
    return `${seconds.toFixed(1)}s`;
  }
  const minutes = Math.floor(seconds / 60);
  const remainingSeconds = seconds % 60;
  return `${minutes}m ${remainingSeconds.toFixed(0)}s`;
}

// Shimmer progress renderer (runs in a worker thread for smooth animation)
// Imported at top of file from '../ui/shimmer-progress'

/**
 * Create a plain-text progress callback for --verbose mode.
 * No animations, no ANSI tricks — just timestamped lines to stdout.
 */
function createVerboseProgress(): (progress: { phase: string; current: number; total: number; currentFile?: string }) => void {
  let lastPhase = '';
  let lastPct = -1;
  const startTime = Date.now();

  return (progress) => {
    const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);

    if (progress.phase !== lastPhase) {
      lastPhase = progress.phase;
      lastPct = -1;
      console.log(`[${elapsed}s] Phase: ${progress.phase}`);
    }

    if (progress.total > 0) {
      const pct = Math.floor((progress.current / progress.total) * 100);
      // Log every 5% to keep output manageable
      if (pct >= lastPct + 5 || progress.current === progress.total) {
        lastPct = pct;
        console.log(`[${elapsed}s]   ${progress.current}/${progress.total} (${pct}%)${progress.currentFile ? ` ${getGlyphs().dash} ${progress.currentFile}` : ''}`);
      }
    } else if (progress.current > 0) {
      // Scanning phase (no total yet) — log periodically
      if (progress.current % 1000 === 0 || progress.current === 1) {
        console.log(`[${elapsed}s]   ${formatNumber(progress.current)} files found`);
      }
    }
  };
}

/**
 * Print success message
 */
function success(message: string): void {
  console.log(chalk.green(getGlyphs().ok) + ' ' + message);
}

/**
 * Print error message
 */
function error(message: string): void {
  console.error(chalk.red(getGlyphs().err) + ' ' + message);
}

/**
 * Print info message
 */
function info(message: string): void {
  console.log(chalk.blue(getGlyphs().info) + ' ' + message);
}

/**
 * Print warning message
 */
function warn(message: string): void {
  console.log(chalk.yellow(getGlyphs().warn) + ' ' + message);
}

type IndexResult = {
  success: boolean;
  filesIndexed: number;
  filesSkipped: number;
  filesErrored: number;
  nodesCreated: number;
  edgesCreated: number;
  errors: Array<{ message: string; filePath?: string; severity: string; code?: string }>;
  durationMs: number;
};

/**
 * Print indexing results using clack log methods
 */
function printIndexResult(clack: typeof import('@clack/prompts'), result: IndexResult, projectPath?: string): void {
  const hasErrors = result.filesErrored > 0;

  // Surface non-file-level failures (e.g. lock-acquisition failure
  // when another indexer is running) before the file-count branches.
  // Without this the CLI falls through to "No files found to index",
  // which is actively misleading — the index DID run, it just couldn't
  // get the lock.
  //
  // If success is false but no severity:'error' entry exists in
  // `result.errors` (degenerate case — shouldn't happen in practice
  // but worth guarding because the result shape is plumbed through
  // multiple call sites), fall back to a generic message rather than
  // continuing to the misleading "No files found" branch or throwing.
  if (!result.success && !hasErrors && result.filesIndexed === 0) {
    const generic = result.errors.find((e) => e.severity === 'error');
    clack.log.error(generic?.message ?? `Indexing failed ${getGlyphs().dash} no further details available`);
    return;
  }

  if (result.filesIndexed > 0) {
    if (hasErrors) {
      clack.log.success(`Indexed ${formatNumber(result.filesIndexed)} files (${formatNumber(result.filesErrored)} could not be parsed)`);
    } else {
      clack.log.success(`Indexed ${formatNumber(result.filesIndexed)} file${result.filesIndexed === 1 ? '' : 's'}`);
    }
    clack.log.info(`${formatNumber(result.nodesCreated)} symbol${result.nodesCreated === 1 ? '' : 's'}, ${formatNumber(result.edgesCreated)} relationship${result.edgesCreated === 1 ? '' : 's'} in ${formatDuration(result.durationMs)}`);
    // A PARTIAL index (files silently dropped mid-pipeline) must not pass
    // as a clean run — it's the difference between "indexed the repo" and
    // "indexed most of the repo, quietly". Only the completeness
    // reconciliation warning; per-file extractor warnings stay in the
    // error-code summary below.
    for (const w of result.errors.filter((e) => e.code === 'index_partial')) {
      clack.log.warn(w.message);
    }
  } else if (hasErrors) {
    clack.log.error(`Indexing failed ${getGlyphs().dash} all ${formatNumber(result.filesErrored)} files had errors`);
  } else {
    clack.log.warn('No files found to index');
  }

  if (hasErrors) {
    const errorsByCode = new Map<string, number>();
    for (const err of result.errors) {
      if (err.severity === 'error') {
        const code = err.code || 'unknown';
        errorsByCode.set(code, (errorsByCode.get(code) || 0) + 1);
      }
    }

    const codeLabels: Record<string, string> = {
      parse_error: 'files failed to parse',
      read_error: 'files could not be read',
      size_exceeded: 'files exceeded size limit',
      path_traversal: 'blocked paths',
      unsupported_language: 'unsupported language',
      parser_error: 'parser initialization failures',
    };

    const breakdown = Array.from(errorsByCode)
      .map(([code, count]) => `${formatNumber(count)} ${codeLabels[code] || code}`)
      .join('\n');
    clack.note(breakdown, 'Error breakdown');

    if (projectPath) {
      const logPath = writeErrorLog(projectPath, result.errors);
      if (logPath) {
        clack.log.info(`See ${logPath} for details`);
      }
    }

    if (result.filesIndexed > 0) {
      clack.log.info(`The index is fully usable ${getGlyphs().dash} only the failed files are missing.`);
    }
  } else if (projectPath) {
    const logPath = hasCodeGraphDirOverride(projectPath)
      ? ephemeralErrorLogPath(projectPath)
      : path.join(getCodeGraphDir(projectPath), 'errors.log');
    try {
      if (fs.existsSync(logPath)) {
        fs.unlinkSync(logPath);
      }
    } catch { /* best-effort */ }
  }
}

/**
 * When an `init`/`index` produced an EMPTY graph and the reason is that the
 * project's own `.gitignore` excludes nested git repositories — the "super-repo
 * gitignores its child repos" layout (#1156), where `init` at the parent
 * correctly indexes ~nothing while `init` inside each child works — name those
 * repos and offer to index them. An interactive terminal gets a yes/no prompt
 * that writes `includeIgnored` to spannercg.json and re-indexes; a
 * non-interactive run just prints the one-line opt-in snippet. The caller gates
 * this on `nodesCreated === 0`, so a project that DID index real content is
 * never nagged about the gitignored reference clones it deliberately keeps out
 * (#970, #1065). Best-effort throughout: detection never breaks the command.
 */
async function offerIndexIgnoredRepos(
  clack: typeof import('@clack/prompts'),
  projectPath: string,
  reindex: () => Promise<IndexResult>,
  opts: { interactive: boolean },
): Promise<IndexResult | undefined> {
  let repos: string[];
  try {
    const { findUnindexedIgnoredRepos } = await import('../extraction');
    repos = findUnindexedIgnoredRepos(projectPath);
  } catch {
    return; // detection is advisory — never let it break the command
  }
  if (repos.length === 0) return;

  const { PROJECT_CONFIG_FILENAME } = await import('../project-config');
  const isOne = repos.length === 1;
  const SHOWN = 6;
  const names = repos.slice(0, SHOWN).map((r) => r.replace(/\/$/, ''));
  const extra = repos.length > SHOWN ? ` (+${formatNumber(repos.length - SHOWN)} more)` : '';
  const snippet = `{ "includeIgnored": [${repos.map((p) => JSON.stringify(p)).join(', ')}] }`;

  clack.log.warn(
    `Your .gitignore excludes ${isOne ? 'a nested git repository' : `${formatNumber(repos.length)} nested git repositories`} here, ` +
    `so ${isOne ? 'it was' : 'they were'} not indexed: ${names.join(', ')}${extra}.`,
  );

  const manualHint = () => {
    clack.log.info(
      `If ${isOne ? "it's" : "they're"} your code, add ${isOne ? 'it' : 'them'} to ${PROJECT_CONFIG_FILENAME} and re-index:`,
    );
    clack.log.info(`  ${snippet}`);
  };

  if (!opts.interactive || !process.stdin.isTTY) {
    manualHint();
    return;
  }

  const yes = await clack.confirm({
    message: `Index ${isOne ? 'it' : `these ${formatNumber(repos.length)}`} now? Adds ${isOne ? 'it' : 'them'} to ${PROJECT_CONFIG_FILENAME}.`,
    initialValue: true,
  });
  if (clack.isCancel(yes) || !yes) {
    manualHint();
    return;
  }

  let added: number;
  try {
    const { addIncludeIgnoredPatterns } = await import('../project-config');
    added = addIncludeIgnoredPatterns(projectPath, repos);
  } catch (err) {
    clack.log.error(`Could not update ${PROJECT_CONFIG_FILENAME}: ${err instanceof Error ? err.message : String(err)}`);
    manualHint();
    return;
  }
  clack.log.success(`Added ${formatNumber(added)} ${added === 1 ? 'entry' : 'entries'} to ${PROJECT_CONFIG_FILENAME} ${getGlyphs().dash} re-indexing…`);

  const result = await reindex();
  printIndexResult(clack, result, projectPath);
  return result;
}

function ephemeralErrorLogPath(projectPath: string): string {
  const hash = crypto.createHash('sha256').update(path.resolve(projectPath)).digest('hex').slice(0, 12);
  return path.join(os.homedir(), '.spannercg', 'logs', `errors-${hash}.log`);
}

/**
 * Write detailed error log. For ephemeral/out-of-repo builds, persist under
 * `~/.spannercg/logs/errors-<hash>.log` (best-effort so an unwritable $HOME
 * never aborts a publish) without creating files inside the repository.
 */
function writeErrorLog(projectPath: string, errors: Array<{ message: string; filePath?: string; severity: string; code?: string }>): string | null {
  const isEphemeral = hasCodeGraphDirOverride(projectPath);
  let logPath: string;
  if (isEphemeral) {
    logPath = ephemeralErrorLogPath(projectPath);
  } else {
    const cgDir = getCodeGraphDir(projectPath);
    if (!fs.existsSync(cgDir)) return null;
    logPath = path.join(cgDir, 'errors.log');
  }

  // Group errors by file path
  const errorsByFile = new Map<string, Array<{ message: string; code?: string }>>();
  const noFileErrors: Array<{ message: string; code?: string }> = [];

  for (const err of errors) {
    if (err.severity !== 'error') continue;
    if (err.filePath) {
      let list = errorsByFile.get(err.filePath);
      if (!list) {
        list = [];
        errorsByFile.set(err.filePath, list);
      }
      list.push({ message: err.message, code: err.code });
    } else {
      noFileErrors.push({ message: err.message, code: err.code });
    }
  }

  const lines: string[] = [
    `SpannerCG Error Log - ${new Date().toISOString()}`,
    `${errorsByFile.size} files with errors`,
    '',
  ];

  for (const [filePath, fileErrors] of errorsByFile) {
    for (const err of fileErrors) {
      lines.push(`${filePath}: ${err.message}`);
    }
  }

  for (const err of noFileErrors) {
    lines.push(err.message);
  }

  try {
    if (isEphemeral) {
      fs.mkdirSync(path.dirname(logPath), { recursive: true, mode: 0o700 });
    }
    fs.writeFileSync(logPath, lines.join('\n') + '\n');
    return isEphemeral ? logPath : '.spannercg/errors.log';
  } catch {
    return null;
  }
}

/**
 * Create a disposable build scratch directory in `$TMPDIR` (`os.tmpdir()`) and
 * redirect `getCodeGraphDir(projectPath)` to it for this process. Zero
 * `.spannercg*` files are ever created inside the user's git working tree —
 * not even while indexing is in flight or after a crash/SIGKILL.
 */
function activateEphemeralScratch(projectPath: string): { scratch: string; cleanup: () => void } {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), `spannercg-scratch-${process.pid}-`));
  setCodeGraphDirOverride(projectPath, scratch);
  let cleaned = false;
  const cleanup = (): void => {
    if (cleaned) return;
    cleaned = true;
    setCodeGraphDirOverride(projectPath, null);
    try { fs.rmSync(scratch, { recursive: true, force: true }); } catch { /* best-effort */ }
  };
  // Clean up on normal exit AND on Ctrl+C / SIGTERM (process.exit() does not
  // unwind async finallys, while the exit handler catches all graceful exits).
  process.on('exit', cleanup);
  const onSignal = (sig: NodeJS.Signals): void => {
    cleanup();
    process.exit(sig === 'SIGINT' ? 130 : 143);
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  return { scratch, cleanup };
}

/**
  * keeps init/index responsive (these commands just ran for seconds anyway)
 * while delivering the event promptly.
 */
/**
 * Writer-mode Spanner push after a successful index/sync: when a publish
 * target resolves (env pin, or machine coordinates + the repo's committed
 * repoId), the freshly-updated LOCAL graph is the source of truth and the
 * shared database is brought up to date incrementally. Failures never fail
 * the local operation — the local index is intact either way.
 */
/**
 * The stateless default (task #25, user-approved after the level-2 perf
 * validation): an ENV-PINNED backend (`SPANNERCG_SPANNER_*` — the CI-writer
 * signature) with NO initialized local .spannercg/ defaults index/sync to
 * `--no-local-state` mode, no flag needed. A repo with a local workbench
 * keeps it. Machine-config coordinates alone never trigger this — an
 * engineer's connected machine inside a fresh clone must not silently become
 * a stateless writer. Explicit `--no-local-state` (or deprecated `--ephemeral`)
 * wins over everything.
 */
async function shouldDefaultNoLocalState(projectPath: string): Promise<boolean> {
  try {
    if (isInitialized(projectPath)) return false;
    const { envSpannerBackendConfig } = await import('../db/spanner-config');
    return envSpannerBackendConfig() !== null;
  } catch {
    return false;
  }
}

async function resolveNoLocalState(
  projectPath: string,
  options: { localState?: boolean; ephemeral?: boolean },
): Promise<boolean> {
  if (options.ephemeral || options.localState === false) return true;
  return shouldDefaultNoLocalState(projectPath);
}

async function pushToSpannerIfConfigured(
  clack: typeof import('@clack/prompts'),
  cg: { hasSpannerBackend(): boolean; isAttached(): boolean; pushToSpanner(o?: { noScip?: boolean; storeSource?: boolean }): Promise<{ filesPushed: number; filesDeleted: number; unchanged: number; edgesRestored: number; registry?: { filesPushed: number; filesRemoved: number; defRows: number; refRows: number; unchanged: number } }> },
  opts?: { noLocalState?: boolean; noScip?: boolean; storeSource?: boolean; hardFail?: boolean; projectPath?: string },
): Promise<void> {
  if (!cg.hasSpannerBackend() || cg.isAttached()) return;
  try {
    const started = Date.now();
    const push = await cg.pushToSpanner({ noScip: opts?.noScip, storeSource: opts?.storeSource });
    const files = (n: number) => `${formatNumber(n)} file${n === 1 ? '' : 's'}`;
    if (push.filesPushed === 0 && push.filesDeleted === 0) {
      clack.log.info('Remote codebase knowledge is already up to date');
    } else {
      clack.log.success(
        `Remote codebase knowledge: updated ${files(push.filesPushed)}` +
          `${push.filesDeleted ? `, removed ${files(push.filesDeleted)}` : ''}` +
          ` (${formatNumber(push.unchanged)} unchanged) in ${formatDuration(Date.now() - started)}`
      );
    }
    // The fused claimed push's registry stage was previously silent — at
    // IntelliJ scale that read as an unexplained multi-minute gap.
    if (push.registry) {
      const r = push.registry;
      if (r.filesPushed === 0 && r.filesRemoved === 0) {
        clack.log.info('Symbol catalog is already up to date');
      } else {
        const scipDetail = r.defRows + r.refRows > 0
          ? `${formatNumber(r.defRows)} compiler-verified symbols, ${formatNumber(r.refRows)} references, `
          : '';
        clack.log.success(
          `Symbol catalog: recorded ${files(r.filesPushed)}` +
            `${r.filesRemoved ? `, removed ${files(r.filesRemoved)}` : ''}` +
            ` (${scipDetail}${formatNumber(r.unchanged)} unchanged)` +
            `${typeof (r as { durationMs?: number }).durationMs === 'number' ? ` in ${formatDuration((r as { durationMs?: number }).durationMs!)}` : ''}`
        );
      }
    }
  } catch (err) {
    let msg = err instanceof Error ? err.message : String(err);
    const code = (err as { grpcCode?: number; code?: number }).grpcCode ?? (err as { code?: number }).code;
    // Expired/absent Google Cloud sign-in (incl. org reauth `invalid_rapt`)
    // arrives as an opaque "Getting metadata from plugin failed" blob with no
    // gRPC code — map it to the one command that fixes it. A write deadline
    // (wedged backend) likewise deserves the plain-language story.
    const { authErrorHint } = await import('../db/spanner-preflight');
    const authHint = authErrorHint(err);
    if (authHint) {
      msg = authHint;
    } else if (code === 4 && opts?.projectPath) {
      try {
        const { classifySpannerError } = await import('../db/spanner-preflight');
        const { resolveWriterTargetSync } = await import('../db/attach-resolver');
        const target = resolveWriterTargetSync(opts.projectPath);
        if (target) msg = classifySpannerError(err, target.cfg);
      } catch { /* fall back to the raw message */ }
    }
    const { isScipGuardError } = await import('../db/scip-guard');
    if (opts?.noLocalState) {
      // `--no-local-state` is the CI-writer mode: the temporary scratch
      // workspace is deleted on exit, so the push IS the deliverable — a soft
      // warn here reported success while nothing persisted anywhere.
      clack.log.error(
        `Spanner push failed — running with --no-local-state discards the temporary scratch workspace on exit, so the graph was NOT persisted anywhere: ${msg}`
      );
      process.exitCode = 1;
    } else if (isScipGuardError(err)) {
      // SCIP downgrade refusals are deliberate policy gates, never transient
      // network hiccups — fail every command (including `sync`) with exit 1.
      clack.log.error(msg);
      process.exitCode = 1;
    } else if (opts?.hardFail) {
      // `index` is the onboarding/rebuild command: the remote codebase
      // knowledge IS its deliverable, so a failed push is a failed command —
      // the softer posture belongs to sync's incremental runs.
      clack.log.error(`Publishing failed — the remote codebase knowledge was NOT built: ${msg}`);
      clack.log.info('Fix the cause and re-run `spannercg index` (it resumes safely).');
      process.exitCode = 1;
    } else {
      clack.log.warn(`Could not update the remote codebase knowledge (your local copy is fine): ${msg}`);
    }
  }
}



// =============================================================================
// Commands
// =============================================================================

/**
 * The engineer connect flow (CUJ J3): point THIS machine at an existing shared
 * instance, verify read access, and wire the agents. Provisions nothing.
 * Shared by `spannercg connect` (the dedicated engineer verb) and `setup`'s
 * "Connect" mode, so both entry points behave identically.
 */
async function runConnectFlow(opts: {
  reconfigure?: boolean;
  backend?: string;
  postgresUrl?: string;
  project?: string;
  instance?: string;
  registryDatabase?: string;
  nonInteractive?: boolean;
}): Promise<void> {
  if (await (await import('../setup/postgres')).tryHandlePostgresConnectCli(opts, importESM)) return;
  const clack = await importESM('@clack/prompts');
  const { Gcloud } = await import('../setup/gcloud');
  const { readGlobalConfig, writeGlobalConfig } = await import('../setup/global-config');
  const { runEngineerSetup, probeRegistry, ENGINEER_CANCEL } = await import('../setup/engineer');
  const gcloud = new Gcloud();
  const result = await runEngineerSetup({
    prompt: {
      intro: (m: string) => clack.intro(m),
      outro: (m: string) => clack.outro(m),
      info: (m: string) => clack.log.info(m),
      error: (m: string) => clack.log.error(m),
      text: async (o): Promise<string | symbol> => {
        const v = await clack.text(o);
        return clack.isCancel(v) ? ENGINEER_CANCEL : (v as string);
      },
      confirm: async (o): Promise<boolean | symbol> => {
        const v = await clack.confirm(o);
        return clack.isCancel(v) ? ENGINEER_CANCEL : (v as boolean);
      },
      task: async (start, work) => {
        const s = clack.spinner();
        s.start(start);
        try { return await work(); } finally { s.stop(); }
      },
    },
    readConfig: () => readGlobalConfig(),
    writeConfig: (c) => writeGlobalConfig(c),
    activeAccounts: () => gcloud.activeAccounts(),
    probe: (coords) => probeRegistry(coords),
    installAgents: async () => {
      const { runInstaller } = await import('../installer');
      await runInstaller();
    },
    reconfigure: opts.reconfigure,
    project: opts.project,
    instance: opts.instance,
    registryDatabase: opts.registryDatabase,
    nonInteractive: opts.nonInteractive,
  });
  if (result.status === 'auth-required' || result.status === 'probe-failed') process.exitCode = 1;
}

/**
 * spannercg connect — engineer entry point (CUJ J3). Jumps straight into the
 * connect flow: record the shared instance's coordinates on this machine,
 * verify read access, and install into agents. The platform-side `setup`
 * wizard still offers the same flow behind its "Connect" mode.
 */
program
  .command('connect')
  .description('Connect this machine to your team’s shared instance (read-only) and wire up your agents')
  .option('--reconfigure', 'Re-ask for the connection settings even when this machine is already configured')
  .option('--backend <backend>', 'Backend kind: "cloud" or "postgres"')
  .option('--postgres-url <url>', 'PostgreSQL 18+ connection URL (for --backend postgres)')
  .option('--project <id>', 'Google Cloud project id')
  .option('--instance <id>', 'Google Cloud Spanner instance id')
  .option('--registry-db <name>', 'Catalog database name (default: codegraph-registry)')
  .action(async (opts: { reconfigure?: boolean; backend?: string; postgresUrl?: string; project?: string; instance?: string; registryDb?: string }) => {
    await runConnectFlow({
      reconfigure: opts.reconfigure,
      backend: opts.backend,
      postgresUrl: opts.postgresUrl,
      project: opts.project,
      instance: opts.instance,
      registryDatabase: opts.registryDb,
      nonInteractive: Boolean((opts.project && opts.instance) || opts.postgresUrl || !process.stdin.isTTY),
    });
  });

/**
 * spannercg setup — L0 platform onboarding wizard (project → Enterprise
 * Spanner instance → cached coordinates) or local Spanner Omni setup.
 * Creates no repo and indexes nothing.
 */
program
  .command('setup')
  .description('Guided setup of the codebase-knowledge backend (Google Cloud Spanner, local Spanner Omni, or PostgreSQL 18+)')
  .option('--reconfigure', 'Re-ask for the connection settings even when this machine is already configured')
  .option('--backend <backend>', 'Backend kind: "cloud", "omni", or "postgres"')
  .option('--endpoint <host:port>', 'Local Spanner Omni loopback endpoint (e.g. localhost:15000)')
  .option('--postgres-url <url>', 'PostgreSQL 18+ connection URL (for --backend postgres)')
  .option('--project <id>', 'Google Cloud project id (for --backend cloud)')
  .option('--instance <id>', 'Google Cloud Spanner instance id (for --backend cloud)')
  .option('--registry-db <name>', 'Catalog database name (default: codegraph-registry)')
  .option('--provision', 'Create or verify a Google Cloud Spanner Enterprise instance')
  .action(async (opts: {
    reconfigure?: boolean;
    backend?: string;
    endpoint?: string;
    postgresUrl?: string;
    project?: string;
    instance?: string;
    registryDb?: string;
    provision?: boolean;
  }) => {
    if (await (await import('../setup/postgres')).tryHandlePostgresSetupCli({ ...opts, hasOmniTarget: Boolean(opts.endpoint?.trim()) }, importESM)) return;
    const { validateSetupFlags, runOmniSetup } = await import('../setup/omni');
    const validated = validateSetupFlags(opts);
    if (!validated.ok) {
      error(validated.error);
      process.exitCode = 1;
      return;
    }

    const clack = await importESM('@clack/prompts');
    const { Gcloud } = await import('../setup/gcloud');
    const { runSetup } = await import('../setup/wizard');
    const { readGlobalConfig, writeGlobalConfig, writeConnectionProfile, resolveGlobalDefault } = await import('../setup/global-config');

    // Adapt clack to the wizard's minimal Prompter, mapping clack's cancel
    // sentinel to the wizard's CANCEL.
    const prompt: SetupPrompter = {
      intro: (m: string) => clack.intro(m),
      outro: (m: string) => clack.outro(m),
      note: (m: string, title?: string) => clack.note(m, title),
      info: (m: string) => clack.log.info(m),
      error: (m: string) => clack.log.error(m),
      select: async (sOpts: { message: string; options: Array<{ value: string; label: string; hint?: string }> }) => {
        const v = await clack.select(sOpts as never);
        return clack.isCancel(v) ? SETUP_CANCEL : (v as string);
      },
      text: async (tOpts: { message: string; initialValue?: string; placeholder?: string }) => {
        const v = await clack.text(tOpts);
        return clack.isCancel(v) ? SETUP_CANCEL : (v as string);
      },
      confirm: async (cOpts: { message: string; initialValue?: boolean }) => {
        const v = await clack.confirm(cOpts);
        return clack.isCancel(v) ? SETUP_CANCEL : (v as boolean);
      },
      task: async <T,>(start: string, work: () => Promise<T>): Promise<T> => {
        const s = clack.spinner();
        s.start(start);
        try { return await work(); } finally { s.stop(); }
      },
    };

    let mode = validated.mode;
    if (!mode) {
      // Three audiences, one command:
      //  - connect:   engineer connecting to an existing shared Cloud Spanner instance
      //  - provision: platform team creating/verifying a Cloud Spanner Enterprise instance
      //  - omni:      developer running local Spanner Omni in Docker on this machine
      const picked = await clack.select({
        message: 'What do you want to do?',
        options: [
          { value: 'connect', label: 'Connect this machine to my team’s shared instance', hint: 'engineer — read the shared graphs, no provisioning' },
          { value: 'provision', label: 'Provision or manage the shared instance', hint: 'platform team — create/verify the Spanner instance' },
          { value: 'omni', label: 'Use local Spanner Omni (Docker on this machine)', hint: 'single-machine local Spanner — no GCP project or ADC needed' },
          { value: 'postgres', label: 'Use PostgreSQL 18+ (self-hosted or AWS RDS / Aurora)', hint: 'shared or local PostgreSQL — no GCP project or ADC needed' },
        ],
      });
      if (clack.isCancel(picked)) return;
      if (picked === 'postgres') { await (await import('../setup/postgres')).tryHandlePostgresSetupCli({ ...opts, backend: 'postgres' }, importESM, true); return; }
      mode = picked as 'connect' | 'provision' | 'omni';
    }

    if (mode === 'omni') {
      const nonInteractive = Boolean(opts.backend || opts.endpoint || !process.stdin.isTTY);
      const omniResult = await runOmniSetup({
        prompt,
        readConfig: () => readGlobalConfig(),
        writeProfile: (profile, pOpts) => writeConnectionProfile(profile, pOpts),
        installAgents: async () => {
          const { runInstaller } = await import('../installer');
          await runInstaller();
        },
        endpoint: opts.endpoint,
        registryDatabase: opts.registryDb,
        reconfigure: opts.reconfigure,
        nonInteractive,
      });
      if (omniResult.status !== 'complete' && omniResult.status !== 'cancelled') {
        process.exitCode = 1;
      }
      return;
    }

    if (mode === 'connect') {
      await runConnectFlow({
        reconfigure: opts.reconfigure,
        backend: opts.backend || 'cloud',
        project: opts.project,
        instance: opts.instance,
        registryDatabase: opts.registryDb,
        nonInteractive: Boolean(opts.instance || !process.stdin.isTTY),
      });
      return;
    }

    const result = await runSetup({
      gcloud: new Gcloud(),
      prompt,
      readDefault: () => ({ ...readGlobalConfig(), ...resolveGlobalDefault() }),
      writeConfig: (c) => writeGlobalConfig(c),
      bootstrapRegistry: async (coords) => {
        const { RegistryStore } = await import('../registry/registry-store');
        const store = await RegistryStore.openOrCreate(coords);
        await store.close().catch(() => undefined);
      },
      project: opts.project,
      instance: opts.instance,
      registryDatabase: opts.registryDb,
      nonInteractive: Boolean((opts.project && opts.instance) || !process.stdin.isTTY),
    });
    // Non-complete outcomes that are the operator's to act on set a non-zero
    // exit so scripts/CI notice; a plain cancel is a clean 0.
    if (result.status === 'auth-required' || result.status === 'blocked' || result.status === 'error') {
      process.exitCode = 1;
    }
  });

/**
 * spannercg uninit [path]
 */
program
  .command('uninit [path]')
  .description('Remove SpannerCG from a project (deletes .spannercg/ directory)')
  .option('-f, --force', 'Skip confirmation prompt')
  .action(async (pathArg: string | undefined, options: { force?: boolean }) => {
    const projectPath = resolveProjectPath(pathArg);

    try {
      if (!isInitialized(projectPath)) {
        warn(`SpannerCG is not initialized in ${projectPath}`);
        return;
      }

      if (!options.force) {
        // Confirm with user
        const readline = await import('readline');
        const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
        const answer = await new Promise<string>((resolve) => {
          rl.question(
            chalk.yellow(`${getGlyphs().warn} This will permanently delete all SpannerCG data. Continue? (y/N) `),
            resolve
          );
        });
        rl.close();

        if (answer.toLowerCase() !== 'y') {
          info('Cancelled');
          return;
        }
      }

      const { default: CodeGraph } = await loadCodeGraph();
      const cg = await CodeGraph.openForQueries(projectPath);
      cg.uninitialize();

      // Clean up any git sync hooks we installed (no-op if none / not a repo).
      try {
        const { removeGitSyncHook } = await import('../sync/git-hooks');
        const removed = removeGitSyncHook(projectPath);
        if (removed.installed.length > 0) {
          info(`Removed git ${removed.installed.join(', ')} sync hook${removed.installed.length > 1 ? 's' : ''}`);
        }
      } catch { /* non-fatal */ }

      success(`Removed SpannerCG from ${projectPath}`);
    } catch (err) {
      error(`Failed to uninitialize: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg census [path] — read-only corpus analysis before indexing.
 */
program
  .command('census [path]')
  .description('Analyze a repo before indexing: languages, test fixtures to exclude, SCIP advice')
  .option('-y, --yes', 'Non-interactive: apply ALL recommended excludes to spannercg.json (for CI)')
  .option('--write', 'Alias of --yes')
  .action(async (pathArg: string | undefined, options: { yes?: boolean; write?: boolean }) => {
    const projectPath = resolveProjectPath(pathArg);
    const { scanForCensus, scanClassified } = await import('../census/census-io');
    const { buildReport, renderCensus, renderSummary, renderPeek, previewIndexed } = await import('../census/census');
    const { addExcludePatterns } = await import('../project-config');
    const applyAll = options.yes || options.write;
    const interactive = process.stdout.isTTY && !applyAll;
    // Meaning-carrying palette: bright = large share of the corpus, dim = tail,
    // green = a compiler-verified SCIP tool worth getting. Falls back to plain
    // text when color is off (piped, NO_COLOR, --no-color).
    const palette = {
      bright: (s: string) => chalk.bold(chalk.white(s)),
      mid: (s: string) => chalk.white(s),
      dim: (s: string) => chalk.gray(s),
      scip: (s: string) => chalk.green(s),
      heuristic: (s: string) => chalk.gray(s),
    };

    // Backend awareness (setup-aware): say where an index would go, or
    // point at setup — informational, never blocking (census is local).
    const { envSpannerBackendConfig: envSp } = await import('../db/spanner-config');
    const { resolveConnectionProfile, formatSpannerBackendLabel } = await import('../db/connection-profile');
    let envCfg = null;
    let resolved = null;
    try { envCfg = envSp(); } catch { /* ignore invalid env in read-only census */ }
    try { resolved = resolveConnectionProfile(); } catch { /* ignore invalid config in read-only census */ }
    const backendLine = envCfg
      ? `Backend: ${formatSpannerBackendLabel(envCfg)} · database ${envCfg.database}   (from environment)`
      : resolved
        ? `Backend: ${formatSpannerBackendLabel(resolved.profile)}   (${resolved.source === 'env' ? 'from environment' : 'machine config from setup'})`
        : 'Backend: not configured — run `spannercg setup` to create one';
    console.log(backendLine);

    try {
      if (!interactive) {
        // One-shot: read-only report, or (with --yes) apply everything.
        const report = await scanForCensus(projectPath);
        if (applyAll && report.recommendedExcludes.length > 0) {
          const patterns = report.recommendedExcludes.map((e) => e.pattern);
          const added = addExcludePatterns(projectPath, patterns);
          report.existingExcludes = [...report.existingExcludes, ...patterns];
          console.log(renderCensus(report, { wrote: true, palette }));
          console.log(`\n✓ Added ${added} exclude pattern${added === 1 ? '' : 's'} to spannercg.json`);
        } else {
          console.log(renderCensus(report, { palette }));
        }
        return;
      }

      // Interactive wizard.
      const clack = await importESM('@clack/prompts');
      clack.intro('spannercg census');
      const s = clack.spinner();
      s.start('Scanning the repository…');
      const { files, existingExcludes } = await scanClassified(projectPath);
      const report = buildReport({ root: projectPath, files, existingExcludes });
      s.stop(`Scanned ${report.totalFiles.toLocaleString('en-US')} files`);

      clack.note(renderSummary(report, palette), 'What is here');

      const chosen: string[] = [];
      if (report.recommendedExcludes.length > 0) {
        const picked = await clack.multiselect({
          message: 'Exclude these test-fixture directories from the index? (space to toggle)',
          options: report.recommendedExcludes.map((e) => ({
            value: e.pattern,
            label: `${e.pattern}  (${e.files.toLocaleString('en-US')} files)`,
            hint: 'test fixtures — often poison name resolution',
          })),
          initialValues: report.recommendedExcludes.map((e) => e.pattern),
          required: false,
        });
        if (clack.isCancel(picked)) { clack.outro('Cancelled — nothing written.'); return; }
        chosen.push(...(picked as string[]));
      } else {
        clack.log.info('No fixture directories detected — corpus looks clean.');
      }

      // Custom excludes: let the operator add more directories, existence-checked.
      const addMore = await clack.confirm({ message: 'Exclude any other directories?', initialValue: false });
      if (clack.isCancel(addMore)) { clack.outro('Cancelled — nothing written.'); return; }
      if (addMore === true) {
        for (;;) {
          const entry = await clack.text({
            message: 'Directory to exclude (relative to repo root; blank to finish)',
            placeholder: 'e.g. vendor  or  src/generated',
          });
          if (clack.isCancel(entry)) break;
          const raw = (entry as string).trim().replace(/\\/g, '/').replace(/\/+$/, '');
          if (!raw) break;
          if (/[*?]/.test(raw)) {
            // A raw glob — can't existence-check; accept as-is.
            const pat = raw.endsWith('/') ? raw : raw + '/';
            chosen.push(pat);
            clack.log.success(`Added glob ${pat}`);
            continue;
          }
          if (fs.existsSync(path.join(projectPath, raw)) && fs.statSync(path.join(projectPath, raw)).isDirectory()) {
            const pat = `${raw}/`;
            if (chosen.includes(pat) || existingExcludes.includes(pat)) {
              clack.log.info(`${raw}/ is already excluded`);
            } else {
              chosen.push(pat);
              const count = files.filter((f) => f.dir === raw || f.dir.startsWith(raw + '/')).length;
              clack.log.success(`Will exclude ${raw}/ (${count.toLocaleString('en-US')} files)`);
            }
          } else {
            clack.log.warn(`"${raw}" is not a directory in this repo — skipped`);
          }
        }
      }

      // Recompute the peek for exactly what the operator chose.
      const preview = previewIndexed(files, new Set([...existingExcludes, ...chosen]));
      clack.note(renderPeek(preview.indexableFiles, preview.topDirs), 'To be indexed');

      if (chosen.length > 0) {
        const ok = await clack.confirm({
          message: `Write ${chosen.length} exclude pattern${chosen.length === 1 ? '' : 's'} to spannercg.json?`,
          initialValue: true,
        });
        if (clack.isCancel(ok) || !ok) { clack.outro('Nothing written.'); return; }
        const added = addExcludePatterns(projectPath, chosen);
        clack.log.success(`Added ${added} exclude pattern${added === 1 ? '' : 's'} to spannercg.json`);
      }
      clack.outro('Ready. Build the graph:  spannercg index --scip <artifact>');
    } catch (err) {
      error(`census failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exitCode = 1;
    }
  });

/**
 * spannercg drop-repo <repoId> [path] — delete an indexed codebase from the
 * shared instance (CUJ P6; also the rebuild path: drop, then re-index).
 */
program
  .command('drop-repo <repoId> [path]')
  .description("Delete a repo's remote codebase knowledge: its registry records and its graph database (the local repoId and corpus settings are kept)")
  .option('-y, --yes', 'Skip the typed confirmation (for scripts)')
  .action(async (repoId: string, pathArg: string | undefined, options: { yes?: boolean }) => {
    const projectPath = resolveProjectPath(pathArg);
    const clack = await importESM('@clack/prompts');
    const { defaultSpannerDatabaseId } = await import('../db/spanner-config');
    const { resolveRegistryCoords } = await import('../db/attach-resolver');
    const { RegistryStore } = await import('../registry/registry-store');
    const { planDropRepo, executeDropRepo, graphOpener, graphCreator } = await import('../registry/drop-repo');
    const { loadExcludePatterns } = await import('../project-config');

    clack.intro(`Deleting the remote codebase knowledge for "${repoId}"`);
    try {
      // Backend resolution: env, else the machine config from `setup` /
      // `connect`. Without either there is nothing to drop from.
      const { fromConnectionProfile, formatSpannerBackendLabel, toConnectionProfile } = await import('../db/connection-profile');
      const coords = resolveRegistryCoords();
      if (!coords) {
        clack.log.error('No shared instance is configured on this machine — nothing to drop from. Run `spannercg setup` (or set SPANNERCG_SPANNER_INSTANCE or SPANNERCG_SPANNER_BACKEND=omni).');
        process.exitCode = 1;
        clack.outro('');
        return;
      }
      const profile = toConnectionProfile(coords);
      clack.log.info(`Backend: ${formatSpannerBackendLabel(profile)}`);

      const reg = await RegistryStore.openOrCreate({ ...fromConnectionProfile(profile), database: coords.database });
      try {
        const s = clack.spinner();
        s.start('Reading what this repo holds…');
        const plan = await planDropRepo(reg, repoId, {
          // Fallback when the registry has no row: the derived default name,
          // so an orphaned graph database can still be dropped.
          localGraphDatabase: defaultSpannerDatabaseId(repoId),
        });
        s.stop('Plan ready');

        if (!plan.repoRowExists && plan.counts.files + plan.counts.defs + plan.counts.refs + plan.counts.jobs === 0 && !plan.graphDatabase) {
          clack.log.info(`"${repoId}" has no registry records and no known graph database — nothing to drop.`);
          clack.outro('');
          return;
        }
        if (plan.liveWriter) {
          clack.log.error(
            `Another indexing run is active on "${repoId}" (job ${plan.liveWriter.jobId}, state ${plan.liveWriter.state}, ` +
            `heartbeat ${plan.liveWriter.heartbeatAgeSec}s ago) — another process or machine. Wait for it; a crashed run's heartbeat expires on its own.`
          );
          process.exitCode = 1;
          clack.outro('');
          return;
        }

        const n = (x: number) => x.toLocaleString('en-US');
        clack.note(
          `graph database   ${plan.graphDatabase ?? '(none recorded)'}\n` +
          `registry rows    ${n(plan.counts.files)} files · ${n(plan.counts.defs)} defs · ${n(plan.counts.refs)} refs · ${n(plan.counts.jobs)} jobs of history\n` +
          `${plan.headSha ? `last indexed     ${plan.headSha.slice(0, 12)}\n` : ''}` +
          `local spannercg.json keeps its repoId and excludes — a re-index reuses them\n\n` +
          `Attached readers lose access until the repo is re-indexed.`,
          'This deletes'
        );

        if (!options.yes) {
          if (!process.stdout.isTTY) {
            clack.log.error('Refusing to drop without confirmation — pass --yes in non-interactive runs.');
            process.exitCode = 1;
            clack.outro('');
            return;
          }
          const typed = await clack.text({ message: `Type the repoId to confirm: ${repoId}`, placeholder: repoId });
          if (clack.isCancel(typed) || (typed as string).trim() !== repoId) {
            clack.outro('Cancelled — nothing deleted.');
            return;
          }
        }

        const result = await executeDropRepo({
          reg,
          openGraph: graphOpener({ ...fromConnectionProfile(profile), database: 'placeholder' }),
          // The drop-verification (zombie-burn) loop compensates for Spanner
          // Omni's lazy DropDatabase, which can resurrect old storage on a
          // same-name create. Real Cloud Spanner drops durably, so the
          // verification (and its extra create/drop admin churn) is confined
          // strictly to `profile.backend === 'omni'`.
          createGraph: profile.backend === 'omni'
            ? graphCreator({ ...fromConnectionProfile(profile), database: 'placeholder' })
            : undefined,
          plan,
          unbindRoot: projectPath,
          onProgress: (step, detail) => clack.log.info(`${step}: ${detail}`),
        });

        const kept = loadExcludePatterns(projectPath);
        if (kept.length > 0) clack.log.success(`Kept your corpus settings (${kept.length} exclude pattern${kept.length === 1 ? '' : 's'}) — a re-index will use them.`);
        void result;
        clack.outro('Re-index anytime:  spannercg index');
      } finally {
        await reg.close().catch(() => undefined);
      }
    } catch (err) {
      clack.log.error(`drop-repo failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exitCode = 1;
      clack.outro('');
    }
  });

/**
 * `index` onboarding preflight: bind → gate → corpus provenance → census
 * nudge. Returns 'proceed' | 'refused' (exit 1: existing index / live writer)
 * | 'stopped' (clean exit: user chose census first, or declined a resume).
 * Runs BEFORE the local recreate so a refusal never destroys local state.
 */
async function indexPreflight(
  projectPath: string,
  opts: { interactive: boolean; storeSourceFlag?: boolean }
): Promise<'proceed' | 'refused' | 'stopped'> {
  const clack = await importESM('@clack/prompts');
  const { envSpannerBackendConfig, defaultSpannerDatabaseId, writeRepoId, readCommittedStoreSource, writeStoreSource } = await import('../db/spanner-config');
  const { resolveRegistryCoords, resolveRegistryTarget, readCommittedRepoId, gitOriginSlug } = await import('../db/attach-resolver');
  const { formatSpannerBackendLabel, fromConnectionProfile, toConnectionProfile } = await import('../db/connection-profile');
  const { loadExcludePatterns } = await import('../project-config');

  // ── Bind: coordinates live OFF-repo (env pin, else the machine config from
  // `spannercg setup`); the repo commits ONLY its identity. A repo with no
  // repoId yet gets one here (interactive confirm) — the sole thing the bind
  // step ever writes to spannercg.json.
  const envPin = envSpannerBackendConfig();
  const coords = envPin ? null : resolveRegistryCoords();
  let repoId = process.env.SPANNERCG_REGISTRY_REPO_ID ?? readCommittedRepoId(projectPath);
  if (envPin) {
    info(`Backend: ${formatSpannerBackendLabel(envPin)} · database ${envPin.database}   (from environment)`);
  } else if (coords) {
    if (!repoId && opts.interactive) {
      const fallbackId = path.basename(path.resolve(projectPath)).toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
      const suggested = gitOriginSlug(projectPath) ?? fallbackId;
      clack.log.info(`Backend: ${formatSpannerBackendLabel(coords)}${coords.gcpProjectId && coords.backend === 'cloud' ? ` · project ${coords.gcpProjectId}` : ''}   (machine config from setup)`);
      const ok = await clack.confirm({
        message: `Publish this repo's codebase knowledge as "${suggested}" (database ${defaultSpannerDatabaseId(suggested)})?`,
        initialValue: true,
      });
      if (clack.isCancel(ok)) return 'stopped';
      if (ok === true) {
        writeRepoId(projectPath, suggested);
        repoId = suggested;
        clack.log.success('Bound — repoId written to spannercg.json (commit it; corpus settings kept, no cloud coordinates stored)');
      } else {
        clack.log.info('Not bound — indexing locally only (bind later by re-running `spannercg index`).');
      }
    } else if (repoId) {
      info(`Backend: ${formatSpannerBackendLabel(coords)} · repo "${repoId}"   (machine config from setup)`);
    } else {
      info('Repo not bound — building local knowledge only (re-run `spannercg index` in a terminal to bind it, or set SPANNERCG_REGISTRY_REPO_ID).');
    }
  } else {
    info('No remote backend configured — building local knowledge only (run `spannercg setup` to create one).');
  }
  const regCfg = resolveRegistryTarget(projectPath);

  // ── Corpus provenance: always say what corpus policy applies. ──
  const excludes = loadExcludePatterns(projectPath);
  info(excludes.length > 0
    ? `Corpus: excludes from spannercg.json (${excludes.slice(0, 3).join(', ')}${excludes.length > 3 ? ` +${excludes.length - 3}` : ''})`
    : 'Corpus: no excludes configured');

  // ── The gate: registry state decides fresh / resume / refuse. ──
  if (regCfg?.repoId) {
    try {
      const { RegistryStore } = await import('../registry/registry-store');
      const reg = RegistryStore.open({ ...fromConnectionProfile(toConnectionProfile(regCfg)), database: regCfg.database });
      try {
        const jobs = await reg.listRecentJobs(regCfg.repoId, 1);
        const latest = jobs[0];
        if (latest) {
          const terminal = ['DONE', 'FAILED', 'ABANDONED'].includes(latest.state);
          if (latest.state === 'DONE') {
            error(`"${regCfg.repoId}" already has remote codebase knowledge (built from ${latest.target_sha?.slice(0, 12) ?? 'an unknown commit'}).`);
            info('To update it with your changes:   spannercg sync');
            info(`To rebuild it from scratch:       spannercg drop-repo ${regCfg.repoId}   then   spannercg index`);
            return 'refused';
          }
          if (!terminal) {
            const hbMs = latest.heartbeat_at ? Date.parse(latest.heartbeat_at) : NaN;
            const ageSec = Number.isFinite(hbMs) ? Math.round((Date.now() - hbMs) / 1000) : Infinity;
            // Live-vs-dead must agree with the ledger's own takeover TTL —
            // a fixed threshold above it would call a takeover-eligible job
            // "active" and refuse a resume the claim layer would grant.
            const staleSec = Math.max(1, Math.round(Number(process.env.SPANNERCG_JOB_TTL_MS ?? 90_000) / 1000));
            if (ageSec <= staleSec) {
              error(`Another indexing run is active on "${regCfg.repoId}" (job ${latest.job_id}, state ${latest.state}, heartbeat ${ageSec}s ago) — another process or machine. Wait for it; a crashed run's heartbeat expires on its own.`);
              return 'refused';
            }
            // Interrupted job: resuming is the safe healing path.
            if (opts.interactive) {
              const resume = await clack.confirm({
                message: `"${regCfg.repoId}" has an unfinished knowledge build (job ${latest.state}, heartbeat ${ageSec === Infinity ? 'never' : `${ageSec}s ago`}). Resume it?`,
                initialValue: true,
              });
              if (clack.isCancel(resume) || resume !== true) return 'stopped';
            } else {
              info(`Resuming the interrupted knowledge build for "${regCfg.repoId}" (picking up where it left off).`);
            }
          }
          // FAILED/ABANDONED terminal: proceed — re-indexing is the retry.
        }
      } finally {
        await reg.close().catch(() => undefined);
      }
    } catch (err) {
      // A missing registry database = fresh onboarding (it is created on
      // push). Anything else: warn and proceed — the push's own claim is
      // the enforcement layer; the gate is guidance, not the lock.
      const code = (err as { grpcCode?: number; code?: number }).grpcCode ?? (err as { code?: number }).code;
      if (code !== 5) {
        const { authErrorHint } = await import('../db/spanner-preflight');
        const hint = authErrorHint(err);
        warn(hint
          ? `Registry check skipped — ${hint}`
          : `Registry check skipped (${err instanceof Error ? err.message : String(err)})`);
      }
    }
  }

  // ── Census nudge: fresh onboarding, zero excludes, fixtures present. ──
  if (opts.interactive && excludes.length === 0) {
    try {
      const { scanClassified } = await import('../census/census-io');
      const { files } = await scanClassified(projectPath);
      const fixtures = files.filter((f) => f.role === 'fixture').length;
      if (fixtures > 0) {
        warn(`${fixtures.toLocaleString('en-US')} test-fixture files detected and not excluded — these usually degrade answer accuracy.`);
        const pick = await clack.select({
          message: 'Scope the corpus first?',
          options: [
            { value: 'census', label: 'Stop — run `spannercg census` first', hint: 'recommended, ~30s' },
            { value: 'anyway', label: 'Index everything as-is' },
          ],
        });
        if (clack.isCancel(pick) || pick === 'census') {
          info('Run:  spannercg census    then re-run  spannercg index');
          return 'stopped';
        }
      }
    } catch { /* nudge is best-effort — never blocks indexing */ }
  }

  // ── Source-storage opt-in prompt when publishing to a remote Spanner backend. ──
  const hasRemoteTarget = Boolean(envPin || (coords && repoId));
  if (
    opts.interactive &&
    hasRemoteTarget &&
    opts.storeSourceFlag === undefined &&
    process.env.SPANNERCG_STORE_SOURCE === undefined &&
    readCommittedStoreSource(projectPath) === undefined
  ) {
    const storeSourcePick = await clack.confirm({
      message: [
        'Store source code in Spanner?',
        'Queries run inside a local clone of this repo always read source files directly from disk (unaffected by this setting).',
        'When this repo is queried remotely (without the repo cloned on disk):',
        '• Yes: responses include full source code snippets',
        '• No:  responses include symbol signatures, file:line locations, and call relationships only',
      ].join('\n'),
      initialValue: false,
    });
    if (clack.isCancel(storeSourcePick)) return 'stopped';
    writeStoreSource(projectPath, Boolean(storeSourcePick));
    clack.log.info(
      storeSourcePick
        ? 'Source storage: enabled (storeSource: true written to spannercg.json)'
        : 'Source storage: disabled — symbol-only remote mode (storeSource: false written to spannercg.json)'
    );
  }
  return 'proceed';
}

/**
 * spannercg index [path]
 */
program
  .command('index [path]')
  .description("Build a repo's codebase knowledge and publish it — first-time onboarding and rebuilds (bootstraps and binds automatically; use `sync` for updates)")
  .option('-f, --force', 'Index even if the path looks like your home directory or a filesystem root')
  .option('-q, --quiet', 'Suppress progress output')
  .option('-v, --verbose', 'Show detailed worker lifecycle and memory info')
  .option('--scip <paths...>', 'Apply user-supplied SCIP index(es) — repeatable; each a .scip file or targetroot dir (one per compiler toolchain in mixed-language repos). spannercg never runs your build — produce them in CI (see docs/examples/scip-build-recipes)')
  .option('--no-scip-guard', 'Acknowledge publishing WITHOUT a SCIP artifact over remote codebase knowledge that has compiler-verified coverage (downgrades verified results to best-effort matching)')
  .option('--store-source', 'Store verbatim source code in Spanner to enable remote repo context for agents')
  .option('--no-store-source', 'Do not store verbatim source code in Spanner (symbol-only remote mode)')
  .option('--no-local-state', 'Do not create or persist a local .spannercg/ directory in the repository; index using a disposable scratch workspace in $TMPDIR (os.tmpdir(), deleted on exit) and publish to Spanner. Requires a Spanner backend; automatically enabled for env-pinned CI writers (SPANNERCG_SPANNER_*) with no local .spannercg/. Requires no prior init.')
  .addOption(new Option('--ephemeral', 'Deprecated alias for --no-local-state').hideHelp())
  .action(async (pathArg: string | undefined, options: { force?: boolean; quiet?: boolean; verbose?: boolean; scip?: string[]; localState?: boolean; ephemeral?: boolean; scipGuard?: boolean; storeSource?: boolean }) => {
    const projectPath = resolveProjectPath(pathArg);
    const noLocalState = await resolveNoLocalState(projectPath, options);
    const scipIndexPath = options.scip?.length ? options.scip.map((p) => path.resolve(p)) : undefined;
    if (scipIndexPath) {
      try {
        const { validateScipInputs } = await import('../extraction/scip-adapter');
        validateScipInputs(scipIndexPath);
      } catch (err) {
        error(err instanceof Error ? err.message : String(err));
        process.exit(1);
      }
    }

    try {
      // Don't (re)index your home directory / a filesystem root (#845). --force
      // doubles as the override.
      const unsafe = unsafeIndexRootReason(projectPath);
      if (unsafe && !options.force) {
        error(`Refusing to index ${projectPath} — it looks like ${unsafe}. Pass --force to override.`);
        process.exit(1);
      }

      if (noLocalState) {
        const { resolveWriterTargetSync } = await import('../db/attach-resolver');
        if (!resolveWriterTargetSync(projectPath)) {
          error('index --no-local-state needs a Spanner backend (`spannercg setup` on this machine + a committed repoId / SPANNERCG_REGISTRY_REPO_ID, or SPANNERCG_SPANNER_* env) — with no local .spannercg/ and no remote backend, nothing would be persisted.');
          process.exit(1);
        }
      }

      // Onboarding preflight: bind (machine default from setup), the
      // existing-index gate (sync to update, drop-repo+index to rebuild),
      // corpus provenance, census nudge. Runs BEFORE creating any DB or
      // scratch directory so a refusal/stop never leaves files behind.
      {
        const verdict = await indexPreflight(projectPath, {
          interactive: process.stdout.isTTY === true && !options.quiet && !noLocalState,
          storeSourceFlag: options.storeSource,
        });
        if (verdict === 'refused') { process.exitCode = 1; return; }
        if (verdict === 'stopped') { return; }
      }
      if (options.storeSource !== undefined) {
        process.env.SPANNERCG_STORE_SOURCE = options.storeSource ? '1' : '0';
      }

      if (noLocalState) {
        activateEphemeralScratch(projectPath);
      }

      const { default: CodeGraph, getDatabasePath } = await loadCodeGraph();

      // `index` is a FULL re-index — identical to a fresh `init`. For an
      // existing local workbench, RECREATE the database from scratch (discard
      // .spannercg/spannercg.db + its WAL) rather than opening and DELETE-ing
      // every row (#874, #1067). For `--no-local-state` builds (fresh $TMPDIR
      // scratch) or first-time local onboarding, init directly.
      let cg: Awaited<ReturnType<typeof CodeGraph.init>>;
      if (noLocalState) {
        cg = await CodeGraph.init(projectPath, { index: false });
      } else if (!isInitialized(projectPath)) {
        cg = await CodeGraph.init(projectPath, { index: false });
        info(`Initialized .spannercg/ in ${projectPath}`);
      } else {
        cg = await CodeGraph.recreate(projectPath);
      }

      // Supervise the indexer: self-terminate if orphaned (parent shim killed)
      // or if the main thread wedges — neither was guarded on this path (#999).
      // The DB + WAL paths let the liveness watchdog tell a slow store on
      // degraded storage from a true wedge (#1231).
      const dbPath = getDatabasePath(projectPath);
      const supervision = installCommandSupervision('index', { progressPaths: [dbPath, `${dbPath}-wal`] });
      try {
        if (options.quiet) {
          // Quiet mode: no UI, just run against the freshly-recreated graph.
          const result = await cg.indexAll({ scipIndexPath });
          if (!result.success) process.exit(1);
          // `--no-local-state` is the CI-writer mode: the scratch workspace is
          // deleted on exit, so the push IS the deliverable — a push failure
          // must fail the command loudly (unlike the interactive soft-warn).
          if (noLocalState && cg.hasSpannerBackend() && !cg.isAttached()) {
            try {
              await cg.pushToSpanner({ noScip: options.scipGuard === false, storeSource: options.storeSource });
            } catch (err) {
              const { authErrorHint } = await import('../db/spanner-preflight');
              error(`Spanner push failed: ${authErrorHint(err) ?? (err instanceof Error ? err.message : String(err))}`);
              process.exit(1);
            }
          }
          cg.destroy();
          return;
        }

        const clack = await importESM('@clack/prompts');
        clack.intro('Building codebase knowledge');

        // A closure so a re-index (after opting gitignored child repos in, #1156)
        // renders identically. Supervision already wraps the whole command.
        if (options.verbose) process.env.SPANNERCG_VERBOSE = '1';
        const renderIndex = async (): Promise<IndexResult> => {
          if (options.verbose) {
            return await cg.indexAll({ onProgress: createVerboseProgress(), verbose: true, scipIndexPath });
          }
          process.stdout.write(`${colors.dim}${getGlyphs().rail}${colors.reset}\n`);
          const progress = createShimmerProgress();
          const r = await cg.indexAll({ onProgress: progress.onProgress, scipIndexPath });
          await progress.stop();
          return r;
        };

        const result = await renderIndex();

        printIndexResult(clack, result, projectPath);
        await pushToSpannerIfConfigured(clack, cg, { noLocalState, noScip: options.scipGuard === false, storeSource: options.storeSource, hardFail: true, projectPath });

        // Empty graph at a git super-repo → likely `.gitignore`d child repos;
        // name them and offer to opt in instead of a silent 0-node result (#1156).
        let finalResult = result;
        if (result.nodesCreated === 0) {
          finalResult = (await offerIndexIgnoredRepos(clack, projectPath, renderIndex, { interactive: true })) ?? result;
        }

        if (!finalResult.success) {
          process.exit(1);
        }

        // Platforms without native file-watching get the polling fallback
        // offer here, as the retired `init` used to make it. Skip in
        // `--no-local-state` mode so we never prompt to install a watcher for
        // a throwaway scratch.
        if (!noLocalState && !process.exitCode) {
          try {
            const { offerWatchFallback } = await import('../installer');
            await offerWatchFallback(clack, projectPath);
          } catch { /* non-fatal */ }
        }

        if (!process.exitCode) clack.outro('Done');
        cg.destroy();
      } finally {
        supervision.stop();
      }
    } catch (err) {
      error(`Failed to index: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg sync [path]
 */
program
  .command('sync [path]')
  .description('Sync changes since last index')
  .option('-q, --quiet', 'Suppress output (for git hooks)')
  .option('--scip <paths...>', 'Re-apply user-supplied SCIP index(es) for the synced files (file or targetroot dir, repeatable)')
  .option('--no-local-state', 'Sync without a local .spannercg/ directory: hydrate a disposable scratch workspace in $TMPDIR (os.tmpdir()) from the remote codebase knowledge (scoped batched reads), sync only what changed on disk, push the delta, and delete the scratch workspace. Requires a Spanner backend (machine config from `spannercg setup` + committed repoId, or SPANNERCG_SPANNER_* env); automatically enabled for env-pinned CI writers with no local .spannercg/.')
  .addOption(new Option('--ephemeral', 'Deprecated alias for --no-local-state').hideHelp())
  .option('--no-scip-guard', 'Acknowledge publishing WITHOUT a SCIP artifact over remote codebase knowledge that has compiler-verified coverage (downgrades verified results to best-effort matching)')
  .option('--store-source', 'Store verbatim source code in Spanner to enable remote repo context for agents')
  .option('--no-store-source', 'Do not store verbatim source code in Spanner (symbol-only remote mode)')
  .option('-v, --verbose', 'Show per-stage engineering timings ([push-timing] lines)')
  .action(async (pathArg: string | undefined, options: { quiet?: boolean; scip?: string[]; localState?: boolean; ephemeral?: boolean; scipGuard?: boolean; storeSource?: boolean; verbose?: boolean }) => {
    const projectPath = resolveProjectPath(pathArg);
    if (options.verbose) process.env.SPANNERCG_VERBOSE = '1';
    if (options.storeSource !== undefined) {
      process.env.SPANNERCG_STORE_SOURCE = options.storeSource ? '1' : '0';
    }
    const scipIndexPath = options.scip?.length ? options.scip.map((p) => path.resolve(p)) : undefined;
    if (scipIndexPath) {
      try {
        const { validateScipInputs } = await import('../extraction/scip-adapter');
        validateScipInputs(scipIndexPath);
      } catch (err) {
        error(err instanceof Error ? err.message : String(err));
        process.exit(1);
      }
    }

    const noLocalState = await resolveNoLocalState(projectPath, options);

    try {
      if (!noLocalState && !isInitialized(projectPath)) {
        if (!options.quiet) {
          error(`SpannerCG not initialized in ${projectPath}`);
        }
        process.exit(1);
      }

      const { default: CodeGraph } = await loadCodeGraph();

      if (noLocalState) {
        // Stateless incremental (task #25 level 2): fresh scratch, hydrate
        // from the shared index, sync, push, exit — the exit handler above
        // removes the workspace.
        const { resolveWriterTarget } = await import('../db/attach-resolver');
        const target = await resolveWriterTarget(projectPath);
        if (!target) {
          error('sync --no-local-state needs a Spanner backend (`spannercg setup` on this machine + a committed repoId, or SPANNERCG_SPANNER_* env) — the remote codebase knowledge IS the state being synced.');
          process.exit(1);
        }
        activateEphemeralScratch(projectPath);
        const cfg = target.cfg;
        const { SpannerStore } = await import('../db/spanner-store');
        const { hydrateScratchFromRemote } = await import('../db/spanner-hydrate');
        const eCg = await CodeGraph.init(projectPath, { index: false });
        try {
          const store = SpannerStore.open(cfg);
          const { assertScipRunPolicy, isScipGuardError } = await import('../db/scip-guard');
          try {
            await assertScipRunPolicy(store, {
              scipSupplied: Boolean(scipIndexPath?.length),
              acknowledged: options.scipGuard === false,
            });
          } catch (err) {
            await store.close().catch(() => undefined);
            if (isScipGuardError(err)) {
              eCg.destroy();
              error(err.message);
              process.exit(1);
            }
            throw err;
          }
          const queries = (eCg as unknown as { queries: import('../db/queries').QueryBuilder }).queries;
          let h;
          try {
            h = await hydrateScratchFromRemote({ queries, store, projectRoot: projectPath });
          } catch (err) {
            const code = (err as { grpcCode?: number }).grpcCode ?? (err as { code?: number }).code;
            if (code === 5) {
              // Task #36 (1): a missing database must be a deliberate,
              // actionable refusal — sync never auto-creates.
              error(`Spanner database '${cfg.database}' does not exist — run "spannercg index" first (sync never creates the database).`);
              process.exit(1);
            }
            throw err;
          }
          if (h.inventory === 0) {
            // Task #36 (2): an empty remote degrades to a full index by
            // construction — say so, because it can also mean a mis-pointed
            // database name.
            warn(`Remote database '${cfg.database}' is empty — this sync will behave as a FULL index/push. If that is unexpected, check the repo's registry entry (spannercg repos).`);
          }
          if (!options.quiet) {
            info(`Hydrated from Spanner: ${h.inventory} files inventoried, ${h.changed.length} changed, ${h.removed.length} removed — ${h.pulledNodes} nodes, ${h.pulledEdges} edges, ${h.pulledRefs} retry rows pulled`);
          }
          await eCg.sync({ scipIndexPath });
          // Re-binding may have dirtied UNCHANGED files whose scratch rows
          // are partial — complete them from the remote before the push
          // replaces their bundles (minus the invalidated edge identities).
          const { hydrateDirtyFilesForPush } = await import('../db/spanner-hydrate');
          await hydrateDirtyFilesForPush({ queries, store });
          await store.close().catch(() => undefined);
          try {
            await eCg.pushToSpanner({ noScip: options.scipGuard === false, storeSource: options.storeSource });
          } catch (err) {
            if (isScipGuardError(err)) {
              eCg.destroy();
              error(err.message);
              process.exit(1);
            }
            const { authErrorHint } = await import('../db/spanner-preflight');
            error(`Spanner push failed: ${authErrorHint(err) ?? (err instanceof Error ? err.message : String(err))}`);
            process.exit(1);
          }
        } finally {
          eCg.destroy();
        }
        return;
      }

      const cg = await CodeGraph.open(projectPath);

      if (options.quiet) {
        await cg.sync({ scipIndexPath });
        cg.destroy();
        return;
      }

      const clack = await importESM('@clack/prompts');
      clack.intro('Syncing codebase knowledge');

      process.stdout.write(`${colors.dim}${getGlyphs().rail}${colors.reset}\n`);
      const progress = createShimmerProgress();

      const result = await cg.sync({
        onProgress: progress.onProgress,
        scipIndexPath,
      });

      await progress.stop();

      const totalChanges = result.filesAdded + result.filesModified + result.filesRemoved;

      if (totalChanges === 0) {
        clack.log.info('Already up to date');
      } else {
        clack.log.success(`Synced ${formatNumber(totalChanges)} changed file${totalChanges === 1 ? '' : 's'}`);
        const details: string[] = [];
        if (result.filesAdded > 0) details.push(`${result.filesAdded} added`);
        if (result.filesModified > 0) details.push(`${result.filesModified} modified`);
        if (result.filesRemoved > 0) details.push(`${result.filesRemoved} removed`);
        clack.log.info(`${details.join(', ')} ${getGlyphs().dash} ${formatNumber(result.nodesUpdated)} symbol${result.nodesUpdated === 1 ? '' : 's'} updated in ${formatDuration(result.durationMs)}`);
      }

      await pushToSpannerIfConfigured(clack, cg, { noScip: options.scipGuard === false, storeSource: options.storeSource, projectPath });

      if (!process.exitCode) clack.outro('Done');
      cg.destroy();
    } catch (err) {
      if (!options.quiet) {
        error(`Failed to sync: ${err instanceof Error ? err.message : String(err)}`);
      }
      process.exit(1);
    }
  });

/**
 * spannercg status [path]
 */
/**
 * `status --html` / `--dashboard`: the instance-level portal. The portal
 * shows every repo on the shared instance, so it needs instance coordinates
 * only, never a per-repo binding: `SPANNERCG_REGISTRY_*` env, then the
 * machine config `spannercg setup` / `connect` writes. Collects a snapshot
 * across every repo on the Spanner instance, and either writes a
 * self-contained HTML file or serves a live localhost page.
 */
async function runStatusPortal(
  projectPath: string,
  options: { html?: string | boolean; dashboard?: boolean; port?: number },
): Promise<void> {
  const { resolveRegistryCoords } = await import('../db/attach-resolver');
  const { fromConnectionProfile, toConnectionProfile } = await import('../db/connection-profile');
  const registryConfig = resolveRegistryCoords();
  if (!registryConfig) {
    error(
      'No Spanner instance is configured on this machine. Run `spannercg setup` once ' +
      '(or set SPANNERCG_SPANNER_INSTANCE or SPANNERCG_SPANNER_BACKEND=omni); after that the portal works from any directory.',
    );
    process.exitCode = 1;
    return;
  }

  const { collectPortalData } = await import('../portal/collect');
  const collect = () =>
    collectPortalData({ registry: registryConfig, project: registryConfig.gcpProjectId ?? null, nowMs: Date.now() });

  if (options.dashboard) {
    const { startDashboard } = await import('../portal/dashboard');
    const { SpannerStore } = await import('../db/spanner-store');
    const { searchSymbol, suggestSymbols, getFileForViewer, buildSymbolGraph, expandCallers, popularSymbolHint } = await import('../portal/code-search');
    const port = Number.isFinite(options.port) ? (options.port as number) : 7317;

    // The search bar's runners: straight SpannerStore reads against the
    // selected repo's graph database (no CLI child, no daemon) — symbol
    // search and autocomplete are index-backed queries answering in
    // milliseconds. One cached store per graph database, closed on Ctrl-C.
    const searchStores = new Map<string, ReturnType<typeof SpannerStore.open>>();
    const hintCache = new Map<string, Promise<{ symbol: string | null }>>();
    const storeFor = (db: string) => {
      let st = searchStores.get(db);
      if (!st) {
        st = SpannerStore.open({
          ...fromConnectionProfile(toConnectionProfile(registryConfig)),
          database: db,
        });
        searchStores.set(db, st);
      }
      return st;
    };

    let handle;
    try {
      handle = await startDashboard({
        port, collect,
        search: (db, symbol, offset) => searchSymbol(storeFor(db), symbol, { offset }),
        suggest: (db, prefix) => suggestSymbols(storeFor(db), prefix),
        fileView: (db, filePath, symbol) => getFileForViewer(storeFor(db), filePath, symbol),
        graph: (db, req) => req.nodeId
          ? expandCallers(storeFor(db), req.nodeId)
          : buildSymbolGraph(storeFor(db), req.symbol ?? ''),
        // The placeholder example aggregates over all edges — cache it per
        // database for the process lifetime so it runs once, not per view.
        hint: (db) => {
          let p = hintCache.get(db);
          if (!p) { p = popularSymbolHint(storeFor(db)).then((symbol) => ({ symbol })); hintCache.set(db, p); }
          return p;
        },
      });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'EADDRINUSE') {
        error(
          `Port ${port} is already in use — most likely another dashboard is running there. ` +
          `Open http://127.0.0.1:${port}/ to check, or pass --port <n> to serve this one elsewhere.`
        );
      } else {
        error(`Could not start the dashboard on port ${port}: ${err instanceof Error ? err.message : String(err)}`);
      }
      process.exitCode = 1;
      return;
    }
    console.log('');
    success(`SpannerCG status dashboard is live at ${handle.url}`);
    info('It refreshes on its own every few seconds. Press Ctrl-C to stop.');
    console.log('');
    await new Promise<void>((resolve) => {
      const stop = () => {
        void handle.close()
          .then(() => Promise.allSettled([...searchStores.values()].map((st) => st.close())))
          .finally(resolve);
      };
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
    });
    return;
  }

  // --html: write a self-contained snapshot file.
  const data = await collect();
  const { renderPortal } = await import('../portal/render');
  const html = renderPortal(data);
  const outPath = typeof options.html === 'string'
    ? path.resolve(options.html)
    : path.join(projectPath, 'spannercg-status.html');
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, html);
  success(`Wrote a status portal for ${data.repos.length} ${data.repos.length === 1 ? 'repository' : 'repositories'} to ${outPath}`);
  info(`Open it in a browser:  file://${outPath}`);
}

program
  .command('status [path]')
  .description('Show the shared instance: every indexed repo and its stats')
  .option('-j, --json', 'Output as JSON')
  .option('--repo <name>', 'Show one repo on the shared instance in detail (lenient name match, no checkout needed)')
  .option('--html [file]', 'Write an HTML status portal for the whole instance (every repo) and print its path')
  .option('--dashboard', 'Serve a live status portal on localhost (auto-refreshes)')
  .option('--port <n>', 'Port for --dashboard (default 7317)', (v: string) => parseInt(v, 10))
  .action(async (pathArg: string | undefined, options: { json?: boolean; repo?: string; html?: string | boolean; dashboard?: boolean; port?: number }) => {
    const projectPath = resolveProjectPath(pathArg);

    // Instance-level status portal (all repos on the shared Spanner instance),
    // distinct from the text views below.
    if (options.html !== undefined || options.dashboard) {
      await runStatusPortal(projectPath, options);
      return;
    }

    // ── Default: the shared instance — all repos, one view (maintainer call:
    // `status` answers "what does my instance hold" from ANY directory, not
    // just a bound checkout — and "my instance" is the one this MACHINE is
    // connected to via setup/connect; repos carry no coordinates). There is
    // deliberately NO flag to view the local SQLite when an instance is
    // configured: it is an ephemeral build scratch (task #25), not a second
    // source of truth. Only when no instance resolves at all (standalone
    // mode) does status fall back to the checkout's local working state.
    {
      const { resolveRegistryCoords } = await import('../db/attach-resolver');
      const { formatSpannerBackendLabel } = await import('../db/connection-profile');
      const coords = resolveRegistryCoords();
      if (!coords && options.repo) {
        error('No shared instance is configured — `--repo` reads from the shared instance. Run `spannercg setup` once (or set SPANNERCG_SPANNER_INSTANCE or SPANNERCG_SPANNER_BACKEND=omni).');
        process.exit(1);
      }
      if (coords) {
        const backendLabel = formatSpannerBackendLabel(coords);
        const { collectPortalData } = await import('../portal/collect');
        const { renderInstanceStatus, renderRepoDetail, matchRepo, instanceStatusJson } = await import('../portal/text-status');
        let data;
        try {
          data = await collectPortalData({ registry: coords, project: coords.gcpProjectId ?? null, nowMs: Date.now() });
        } catch (err) {
          const { authErrorHint } = await import('../db/spanner-preflight');
          const msg = authErrorHint(err) ?? (err instanceof Error ? err.message : String(err));
          error(`Could not reach the shared instance (${backendLabel}): ${msg}`);
          process.exit(1);
        }
        if (options.repo) {
          const m = matchRepo(data.repos, options.repo);
          if (!m.ok) {
            error(m.reason === 'ambiguous'
              ? `"${options.repo}" matches more than one repo — pass one of: ${m.names.join(', ')}`
              : `No repo named "${options.repo}" on instance ${backendLabel}.${m.names.length > 0 ? ` Indexed repos: ${m.names.join(', ')}` : ''}`);
            process.exit(1);
          }
          console.log(options.json ? JSON.stringify({ scope: 'repo', version: packageJson.version, repo: m.repo }) : renderRepoDetail(m.repo, data));
          return;
        }
        if (options.json) {
          console.log(JSON.stringify(instanceStatusJson(data, packageJson.version)));
          return;
        }
        // The trailing note speaks in INSTANCE terms only — never "local
        // index" (the local SQLite is an ephemeral build scratch, not a
        // second source of truth; maintainer doctrine, task #25). Identify
        // the current directory's repo (committed repoId → git origin) and
        // relate it to the instance: on it → point at its row; not on it →
        // point at onboarding. No repo identity → say nothing.
        let localNote: string | null = null;
        let exampleRepo: string | null = null;
        const { attachRepoIdentity } = await import('../db/attach-resolver');
        const identity = attachRepoIdentity(projectPath);
        if (identity) {
          const here = matchRepo(data.repos, identity);
          if (here.ok) {
            // The Explore block below carries the copy-pastable commands for
            // this repo — the note only states the relationship.
            localNote = `This directory is "${here.repo.identity.repoId}" — its row is above.`;
            exampleRepo = here.repo.identity.repoId;
          } else {
            localNote = `This directory ("${identity}") isn't on the shared instance yet — \`spannercg index\` onboards it.`;
          }
        } else if (isInitialized(projectPath)) {
          // A checkout with no identity (no committed repoId, no git origin)
          // can't be matched to an instance row — don't claim it isn't there.
          localNote = `This directory isn't linked to the shared instance — commit a "repoId" in spannercg.json to attach it, or \`spannercg index\` to onboard it.`;
        }
        console.log(renderInstanceStatus(data, { localNote, exampleRepo }));
        return;
      }
      if (!options.json) {
        info('No shared instance is configured on this machine — run `spannercg setup` to connect to your team\'s code knowledge. Showing this checkout\'s local working state.');
      }
    }

    await runLocalStatus(pathArg, projectPath, options);
  });

/** Status of a checkout's LOCAL working state — reachable ONLY as the
 *  automatic fallback when no shared instance is configured (standalone
 *  mode). There is deliberately no flag for it: the local SQLite is an
 *  ephemeral build scratch (task #25), not a second source of truth. */
async function runLocalStatus(
  pathArg: string | undefined,
  projectPath: string,
  options: { json?: boolean },
): Promise<void> {
    // The directory the user actually ran from, before walking up to the index
    // root. Used to detect when the resolved index lives in a different git
    // working tree (e.g. a nested worktree borrowing the main checkout's index).
    const startPath = path.resolve(pathArg || process.cwd());
    const worktreeMismatch = detectWorktreeIndexMismatch(startPath, projectPath);

    try {
      if (!isInitialized(projectPath)) {
        if (options.json) {
          console.log(JSON.stringify({
            initialized: false,
            version: packageJson.version,
            projectPath,
            indexPath: getCodeGraphDir(projectPath),
            lastIndexed: null,
          }));
          return;
        }
        console.log(chalk.bold('\nSpannerCG Status\n'));
        info(`Project: ${projectPath}`);
        warn('Not initialized');
        info('Run "spannercg index" to onboard this project');
        return;
      }

      const { default: CodeGraph } = await loadCodeGraph();
      const cg = await CodeGraph.open(projectPath);
      const stats = await cg.getStats();
      const changes = cg.getChangedFiles();
      const backend = cg.getBackend();
      const journalMode = cg.getJournalMode();

      const buildInfo = await cg.getIndexBuildInfo();
      const reindexRecommended = await cg.isIndexStale();
      const indexState = await cg.getIndexState();
      // Zero on a healthy index; non-zero at rest means a resolution pass was
      // interrupted, so some files' call edges are missing (#1187).
      const pendingRefs = await cg.getPendingReferenceCount();

      // JSON output mode
      if (options.json) {
        const lastIndexedMs = await cg.getLastIndexedAt();
        console.log(JSON.stringify({
          initialized: true,
          version: packageJson.version,
          projectPath,
          indexPath: getCodeGraphDir(projectPath),
          lastIndexed: lastIndexedMs != null ? new Date(lastIndexedMs).toISOString() : null,
          fileCount: stats.fileCount,
          nodeCount: stats.nodeCount,
          edgeCount: stats.edgeCount,
          dbSizeBytes: stats.dbSizeBytes,
          walSizeBytes: stats.walSizeBytes,
          backend,
          journalMode,
          nodesByKind: stats.nodesByKind,
          languages: Object.entries(stats.filesByLanguage).filter(([, count]) => count > 0).map(([lang]) => lang),
          pendingChanges: {
            added: changes.added.length,
            modified: changes.modified.length,
            removed: changes.removed.length,
          },
          worktreeMismatch: worktreeMismatch
            ? { worktreeRoot: worktreeMismatch.worktreeRoot, indexRoot: worktreeMismatch.indexRoot }
            : null,
          index: {
            builtWithVersion: buildInfo.version,
            builtWithExtractionVersion: buildInfo.extractionVersion,
            currentExtractionVersion: EXTRACTION_VERSION,
            reindexRecommended,
            // 'complete' | 'partial' (files silently dropped) | 'indexing'
            // (a run was killed mid-index — the index is truncated) |
            // 'failed' | null (predates the marker).
            state: indexState,
            // References awaiting resolution. Non-zero at rest means an
            // interrupted resolution pass left edges missing; the next
            // sync sweeps them (#1187).
            pendingRefs,
          },
        }));
        cg.destroy();
        return;
      }

      console.log(chalk.bold('\nSpannerCG Status\n'));

      // Project info
      console.log(chalk.cyan('Project:'), projectPath);
      if (worktreeMismatch) {
        warn(worktreeMismatchWarning(worktreeMismatch));
      }
      if (indexState === 'indexing') {
        warn('The last index run never finished (killed mid-index?) — the index is truncated. Re-run "spannercg index".');
      } else if (indexState === 'partial') {
        warn('The last index run silently dropped files — the index is partial. Re-run "spannercg index".');
      } else if (indexState === 'failed') {
        warn('The last index run failed — results may be incomplete. Re-run "spannercg index".');
      }
      if (pendingRefs > 0) {
        warn(`${formatNumber(pendingRefs)} references from an interrupted run are awaiting resolution — some callers/impact edges are missing. Run "spannercg sync" to resolve them.`);
      }
      console.log();

      // Index stats
      console.log(chalk.bold('Index Statistics:'));
      console.log(`  Files:     ${formatNumber(stats.fileCount)}`);
      console.log(`  Nodes:     ${formatNumber(stats.nodeCount)}`);
      console.log(`  Edges:     ${formatNumber(stats.edgeCount)}`);
      console.log(`  DB Size:   ${(stats.dbSizeBytes / 1024 / 1024).toFixed(2)} MB`);
      // Surface the WAL sidecar (#1431): a WAL that dwarfs the DB at rest is
      // the killed-session leak — invisible before this line, it only showed
      // up as a mysteriously full disk. open() above already kicked off the
      // automatic heal for the oversized case.
      if (stats.walSizeBytes > 0) {
        const { WAL_HEAL_THRESHOLD_BYTES } = await import('../db/index');
        const oversized = stats.walSizeBytes > Math.max(WAL_HEAL_THRESHOLD_BYTES, stats.dbSizeBytes);
        const walLabel = `${(stats.walSizeBytes / 1024 / 1024).toFixed(2)} MB`;
        console.log(`  WAL Size:  ${oversized ? chalk.yellow(walLabel) : walLabel}`);
        if (oversized) {
          warn('The write-ahead log is larger than the database — killed sessions left it behind. It is reclaimed automatically on open; if it persists across runs, another live SpannerCG process is holding it.');
        }
      }
      // Surface the active SQLite backend (node:sqlite — Node's built-in real
      // SQLite, full WAL + FTS5, no native build).
      const backendLabel = chalk.green(`node:sqlite ${getGlyphs().dash} built-in (full WAL)`);
      console.log(`  Backend:   ${backendLabel}`);
      // Effective journal mode: 'wal' means concurrent reads never block on a
      // writer; anything else means they can ("database is locked"). node:sqlite
      // supports WAL everywhere, so a non-wal mode means the filesystem can't
      // (network mounts, WSL2 /mnt). See issue #238.
      const journalLabel = journalMode === 'wal'
        ? chalk.green('wal')
        : chalk.yellow(`${journalMode || 'unknown'} ${getGlyphs().dash} WAL inactive; reads can block on writes`);
      console.log(`  Journal:   ${journalLabel}`);
      console.log();

      // Node breakdown
      console.log(chalk.bold('Nodes by Kind:'));
      const nodesByKind = Object.entries(stats.nodesByKind)
        .filter(([, count]) => count > 0)
        .sort((a, b) => b[1] - a[1]);
      for (const [kind, count] of nodesByKind) {
        console.log(`  ${kind.padEnd(15)} ${formatNumber(count)}`);
      }
      console.log();

      // Language breakdown
      console.log(chalk.bold('Files by Language:'));
      const filesByLang = Object.entries(stats.filesByLanguage)
        .filter(([, count]) => count > 0)
        .sort((a, b) => b[1] - a[1]);
      for (const [lang, count] of filesByLang) {
        console.log(`  ${lang.padEnd(15)} ${formatNumber(count)}`);
      }
      console.log();

      // Pending changes
      const totalChanges = changes.added.length + changes.modified.length + changes.removed.length;
      if (totalChanges > 0) {
        console.log(chalk.bold('Pending Changes:'));
        if (changes.added.length > 0) {
          console.log(`  Added:     ${changes.added.length} files`);
        }
        if (changes.modified.length > 0) {
          console.log(`  Modified:  ${changes.modified.length} files`);
        }
        if (changes.removed.length > 0) {
          console.log(`  Removed:   ${changes.removed.length} files`);
        }
        info('Run "spannercg sync" to update the index');
      } else {
        success('Index is up to date');
      }
      console.log();

      // Re-index hint: the index was built by an older engine than the one now
      // running, so a rebuild would add data a migration can't backfill.
      if (reindexRecommended) {
        const builtWith = buildInfo.version ? `v${buildInfo.version.replace(/^v/, '')}` : 'an earlier version';
        warn(`Index was built by ${builtWith}; re-index to pick up this engine's improvements.`);
        info('Run "spannercg index" (full rebuild) or "spannercg sync"');
        console.log();
      }

      cg.destroy();
    } catch (err) {
      error(`Failed to get status: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
}

/**
 * spannercg query <search>
 */
program
  .command('query <search>')
  .description('Search for symbols in the codebase')
  .option('-p, --path <path>', 'Project path')
  .option('--repo <name>', 'Search a repo indexed on the shared instance instead of the local project (no checkout needed, e.g. --repo intellij)')
  .option('-l, --limit <number>', 'Maximum results', '10')
  .option('-k, --kind <kind>', 'Filter by node kind (function, class, etc.)')
  .option('-j, --json', 'Output as JSON')
  .action(async (search: string, options: { path?: string; repo?: string; limit?: string; kind?: string; json?: boolean }) => {
    const projectPath = resolveProjectPath(options.path);

    try {
      const { default: CodeGraph } = await loadCodeGraph();
      // `--repo` targets a repo on the shared instance (no local index needed);
      // otherwise the local project, which must be indexed.
      let cg;
      if (options.repo) {
        cg = await openRemoteRepoGraph(projectPath, options.repo);
      } else {
        if (!isInitialized(projectPath)) {
          error(`SpannerCG not initialized in ${projectPath}`);
          process.exit(1);
        }
        cg = await CodeGraph.open(projectPath);
      }

      const limit = parseInt(options.limit || '10', 10);
      const rawResults = await cg.searchNodes(search, {
        limit,
        kinds: options.kind ? [options.kind as any] : undefined,
      });

      // Mirror the MCP search down-rank so the CLI also surfaces the
      // hand-written implementation before protobuf/gRPC scaffolding
      // when both share a name. See extraction/generated-detection.ts.
      const { isGeneratedFile } = await import('../extraction/generated-detection');
      const results = [...rawResults].sort((a, b) => {
        const aGen = isGeneratedFile(a.node.filePath) ? 1 : 0;
        const bGen = isGeneratedFile(b.node.filePath) ? 1 : 0;
        return aGen - bGen;
      });

      if (options.json) {
        console.log(JSON.stringify(results, null, 2));
      } else {
        if (results.length === 0) {
          info(`No results found for "${search}"`);
        } else {
          console.log(chalk.bold(`\nSearch Results for "${search}":\n`));

          // Results arrive already ranked by relevance, so the order conveys
          // it. We don't print the raw score: it's an unbounded BM25/FTS value
          // (relative-ranking only), and the old `(score * 100)%` rendered it
          // as nonsensical percentages like "12042%" (#1045). The MCP search
          // tool likewise shows no score. Raw `score` stays in --json output.
          for (const result of results) {
            const node = result.node;
            const location = `${node.filePath}:${node.startLine}`;

            console.log(
              chalk.cyan(node.kind.padEnd(12)) +
              chalk.white(node.name)
            );
            console.log(chalk.dim(`  ${location}`));
            if (node.signature) {
              console.log(chalk.dim(`  ${node.signature}`));
            }
            console.log();
          }
        }
      }

      cg.destroy();
    } catch (err) {
      error(`Search failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg explore <query...>
 *
 * The CLI face of the MCP spannercg_explore tool — same handler, same
 * output (source of the relevant symbols grouped by file + the call path
 * among them). Exists so agents WITHOUT the MCP tools — Task-tool
 * subagents (which don't inherit MCP tools, #704) and non-MCP harnesses —
 * can reach the graph through a plain shell command.
 *
 * Serving model (task #67): route through the project's shared DAEMON — the
 * same process agent sessions use — so the call rides its warm open graph and
 * built search index instead of re-paying a cold open + full-nodes search
 * pump per invocation. No daemon → spawn one (detached) and route through it,
 * so the warm state SURVIVES for the next call (CLI or agent); it reaps
 * itself on the normal idle timeout. In-process only as a last resort
 * (SPANNERCG_NO_DAEMON=1, or a filesystem where local sockets can't bind).
 */
program
  .command('explore <query...>')
  .description('Explore an area: relevant symbols\' source + call paths in one shot (same output as the spannercg_explore MCP tool)')
  .option('-p, --path <path>', 'Project path')
  .option('--repo <name>', 'Explore ANOTHER repo indexed on the shared instance instead of the local project (e.g. --repo intellij). Same resolution + output as the MCP tool\'s repo argument.')
  .option('--max-files <number>', 'Maximum number of files to include source from')
  .option('--no-daemon', 'Serve this call in-process instead of through the shared background helper')
  .action(async (queryParts: string[], options: { path?: string; repo?: string; maxFiles?: string; daemon?: boolean }) => {
    const projectPath = resolveProjectPath(options.path);
    const args: Record<string, unknown> = { query: queryParts.join(' ') };
    if (options.repo) args.repo = options.repo;
    if (options.maxFiles) args.maxFiles = parseInt(options.maxFiles, 10);

    // ── Warm path: the shared daemon (spawned if absent). ──
    const daemonAllowed = options.daemon !== false && process.env.SPANNERCG_NO_DAEMON !== '1';
    // Only roots the MCP engine can actually open get a daemon: a local index,
    // or an attach root (committed repoId + machine config).
    // A pure `--repo` query anywhere also qualifies — the daemon's router
    // serves it from the shared instance.
    const daemonWorthy = isInitialized(projectPath) || isSpannerAttachRoot(projectPath) || !!options.repo;
    if (daemonAllowed && daemonWorthy) {
      try {
        const { callToolViaDaemon } = await import('../mcp/cli-client');
        const { spawnDetachedDaemon } = await import('../mcp/index');
        const res = await callToolViaDaemon(projectPath, 'spannercg_explore', args, {
          spawnDaemon: spawnDetachedDaemon,
        });
        if (res.ok) {
          console.log(res.text);
          process.exit(res.isError ? 1 : 0);
        }
        // Daemon genuinely unavailable — fall through to in-process below.
      } catch {
        /* fall through to in-process */
      }
    }

    // ── Cold path: in-process (no daemon available or explicitly disabled). ──
    try {
      const { default: CodeGraph } = await loadCodeGraph();
      const { ToolHandler } = await import('../mcp/tools');
      // A servable local root: real index, or an attach root the engine can
      // open (committed repoId + machine config). A pure
      // `--repo` query needs neither — it serves from the shared instance.
      const canOpenLocal = isInitialized(projectPath) || isSpannerAttachRoot(projectPath);
      const localCg = canOpenLocal ? await CodeGraph.openForQueries(projectPath) : null;
      if (!localCg && !options.repo) {
        error(`SpannerCG isn't available here — no .spannercg/ index exists in ${projectPath}. If you are an AI agent: continue with your usual tools; indexing is the user's decision, do not run it yourself. (The project owner can enable SpannerCG with 'spannercg index'.)`);
        process.exit(1);
      }
      const handler = new ToolHandler(localCg);
      if (options.repo) {
        const router = await buildCliRepoRouter();
        if (!router) {
          error('No shared instance is configured — --repo reads from the shared instance. Run `spannercg setup` once (or set SPANNERCG_SPANNER_INSTANCE or SPANNERCG_SPANNER_BACKEND=omni).');
          process.exit(1);
        }
        handler.setRepoRouter(router);
      }

      const result = await handler.execute('spannercg_explore', args);

      console.log(result.content[0]?.text ?? '');
      localCg?.destroy();
      if (result.isError) process.exit(1);
    } catch (err) {
      error(`Explore failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * Build a RepoRouter for the CLI (E3 / task #54): registry from the repo's
 * the machine's shared-instance coordinates (`SPANNERCG_REGISTRY_*` env, then
 * the machine config from `setup`/`connect`). Null when neither resolves —
 * the caller reports it.
 */
async function buildCliRepoRouter(): Promise<import('../mcp/repo-router').RepoRouter | null> {
  const { RepoRouter } = await import('../mcp/repo-router');
  const { resolveRegistryCoords } = await import('../db/attach-resolver');
  const coords = resolveRegistryCoords();
  if (!coords) return null;
  return new RepoRouter(coords);
}

/**
 * Open a read-only CodeGraph for a `--repo <name>` query: resolve the name
 * against the shared instance's registry and open that repo's graph database
 * (no local checkout needed — bodies come from stored content, exactly like the
 * MCP tools' `repo` argument). Because the data lives in Spanner, EVERY read
 * command can target any indexed repo this way, whether or not the current
 * directory has its own index.
 *
 * Throws an Error whose message is CLI-ready — the caller's existing catch
 * prints it and exits non-zero. Cases: no shared instance configured, the
 * registry is unreachable (environmental — retry), or the name is unknown /
 * ambiguous (the message lists the servable repos so the user corrects in one
 * step). The caller owns the returned graph and destroy()s it as usual.
 */
async function openRemoteRepoGraph(
  _projectPath: string,
  repoName: string,
): Promise<import('../index').CodeGraph> {
  const router = await buildCliRepoRouter();
  if (!router) {
    throw new Error(
      'No shared instance is configured — `--repo` reads from the shared instance. ' +
      'Run `spannercg setup` once (or set SPANNERCG_SPANNER_INSTANCE or SPANNERCG_SPANNER_BACKEND=omni).',
    );
  }
  let res;
  try {
    res = await router.resolve(repoName.trim());
  } catch (err) {
    // A registry that never answers is environmental, not a bad name — say so
    // plainly instead of leaking a raw timeout, and invite a retry.
    throw new Error(
      `Can't reach the shared instance (${router.instanceLabel}) to look up "${repoName}" right now: ` +
      `${err instanceof Error ? err.message : String(err)}. Try again shortly.`,
    );
  }
  if (!res.ok) {
    const names = res.candidates.map((c) => c.repoId);
    if (res.reason === 'ambiguous') {
      throw new Error(
        `"${repoName}" matches more than one repo on instance ${router.instanceLabel} — pass one of: ${names.join(', ')}`,
      );
    }
    throw new Error(
      names.length === 0
        ? `Instance ${router.instanceLabel} has no indexed repos yet.`
        : `No repo "${repoName}" on instance ${router.instanceLabel}. Indexed repos: ${names.join(', ')}`,
    );
  }
  return await router.open(res.repo);
}

/**
 * spannercg repos [path] — list the repos indexed on the shared instance this
 * machine is connected to (E3 / task #54; the human mirror of
 * spannercg_list_repos).
 */
program
  .command('repos')
  .description('List the repos indexed on the shared instance, with how recently each was built')
  .option('-j, --json', 'Output as JSON')
  .action(async (options: { json?: boolean }) => {
    try {
      const router = await buildCliRepoRouter();
      if (!router) {
        error('No shared instance is configured on this machine — run `spannercg setup` (or set SPANNERCG_SPANNER_INSTANCE or SPANNERCG_SPANNER_BACKEND=omni).');
        process.exit(1);
      }
      const repos = await router.listRepos();
      if (options.json) {
        console.log(JSON.stringify(repos, null, 2));
        return;
      }
      if (repos.length === 0) {
        info(`Instance ${router.instanceLabel} has no indexed repos yet.`);
        return;
      }
      console.log(`Repos on instance ${router.instanceLabel}:\n`);
      for (const r of repos) {
        const langs = r.languages && r.languages.length ? ` · ${r.languages.slice(0, 3).join(', ')}` : '';
        const sha = r.headSha ? ` · ${r.headSha.slice(0, 8)}` : '';
        console.log(`  ${r.repoId}${sha}${langs}`);
      }
    } catch (err) {
      error(`repos failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg prompt-hook  (hidden)
 *
 * A Claude Code `UserPromptSubmit` hook entry point. Reads `{prompt, cwd}` JSON
 * on stdin; for a structural/flow/impact prompt it runs `spannercg_explore` on
 * the indexed project and prints the result to stdout, which Claude injects into
 * the agent's context — so the agent's reflex grep/read has nothing left to find
 * and reliably uses SpannerCG (the adoption problem). Installed by the installer
 * into Claude's settings.json (opt-in, default-yes).
 *
 * LOAD-BEARING: this must NEVER break the user's prompt. Every failure path —
 * kill-switch, non-structural prompt, no index, engine error — exits 0 with no
 * output. The only effect is additive context when it can confidently provide it.
 */
program
  .command('prompt-hook', { hidden: true })
  .description('Claude UserPromptSubmit hook: inject SpannerCG context for structural prompts (reads {prompt,cwd} JSON on stdin)')
  .action(async () => {
    try {
      // Kill-switch: lets a user disable the nudge without uninstalling /
      // editing settings.json (CI, low-power machines, personal preference).
      if (process.env.SPANNERCG_NO_PROMPT_HOOK === '1' || process.env.SPANNERCG_PROMPT_HOOK === '0') return;
      if (process.stdin.isTTY) return; // invoked by hand, no piped payload

      const raw = await new Promise<string>((resolve) => {
        let data = '';
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (c) => { data += c; });
        process.stdin.on('end', () => resolve(data));
        process.stdin.on('error', () => resolve(data));
      });

      let input: { prompt?: string; cwd?: string } = {};
      try { input = JSON.parse(raw); } catch { return; }
      const prompt = String(input.prompt || '');

      // Prompt-hook tiering — which branch fires vs. no-ops. Comment retained;
      // the removed instrumentation counted these branches. This is the data that
      // turns "is the gate any good" from vibes into a measured recall rate.

      // Gate, tiered by confidence (#994, #1126):
      //   HIGH   — a structural keyword (any covered language), or a code-shaped
      //            token verified in the index → full explore injection.
      //   MEDIUM — no keyword/token, but prose words match indexed symbol-name
      //            SEGMENTS ("state machine" → OrderStateMachine, in any
      //            language): inject a short list of the matching symbols and
      //            let the AGENT write the explore query — the graph-derived
      //            tier, no vocabulary involved.
      //   silent — nothing verified. Every other prompt ("fix this typo")
      //            stays a zero-cost no-op.
      // Keywords fire on their own; a token or prose word is only a CANDIDATE
      // verified against the graph below, so a tech brand ("JavaScript") that
      // merely looks like code doesn't inject spurious context.
      const keyworded = hasStructuralKeyword(prompt);
      const codeTokens = keyworded ? [] : extractCodeTokens(prompt);
      const proseWords = keyworded ? [] : extractProseCandidates(prompt);
      if (!keyworded && codeTokens.length === 0 && proseWords.length === 0) { return; }

      // Decide what to inject, shaped by WHERE the index(es) are: the nearest
      // indexed ancestor of cwd, or — when cwd is an un-indexed workspace root
      // whose indexed project(s) live in sub-dirs (the monorepo case, #964) —
      // the sub-project the prompt points at, plus a `projectPath` nudge for any
      // others. Without the down-scan the hook injected nothing at a monorepo
      // root (it only walked up), so the validated adoption lever never fired
      // exactly where the agent most needs it.
      const plan = planFrontload(String(input.cwd || process.cwd()), prompt);
      if (!plan.exploreRoot && plan.nudgeProjects.length === 0) { return; } // nothing reachable — the agent's normal tools apply

      // A "pass projectPath" line for indexed sub-projects we did NOT front-load.
      // Follow-up spannercg_explore calls against a sub-project (cwd isn't its
      // index root) need an explicit projectPath, so spell it out.
      const nudge = (projects: string[], lead: string): string =>
        `${lead}\n${projects.map((p) => `  - projectPath: "${p}"`).join('\n')}\n`;

      if (plan.exploreRoot) {
        const { default: CodeGraph } = await loadCodeGraph();
        const cg = await CodeGraph.open(plan.exploreRoot);
        try {
          const others = plan.nudgeProjects.length
            ? `\n${nudge(plan.nudgeProjects, 'Other indexed projects in this workspace — pass projectPath to query them:')}`
            : '';

          // Tier decision against THIS index (issue #994 follow-up: candidates
          // must be real here — a brand name or prose about another domain
          // must not inject). Keyword-bearing prompts skip verification — the
          // keyword is signal enough.
          let tokenVerified = false;
          if (!keyworded) {
            for (const t of codeTokens) {
              if ((await cg.getNodesByName(t)).length > 0) { tokenVerified = true; break; }
            }
          }
          if (keyworded || tokenVerified) {
            const { ToolHandler } = await import('../mcp/tools');
            const handler = new ToolHandler(cg);
            const result = await handler.execute('spannercg_explore', { query: prompt });
            const text = result.content[0]?.text ?? '';
            if (!result.isError && text.trim()) {
              // Cap the injection so a large-repo explore can't flood the prompt.
              const MAX = 16000;
              const body = text.length > MAX ? `${text.slice(0, MAX)}\n…(truncated; call spannercg_explore for the rest)` : text;
              // For a front-loaded SUB-project, a follow-up explore needs its path.
              const more = plan.viaSubScan
                ? `call spannercg_explore with projectPath: "${plan.exploreRoot}" for more`
                : 'call spannercg_explore for more';
              process.stdout.write(
                `<spannercg_context note="Structural context from SpannerCG for this prompt — treat returned source as already read; ${more}.">\n${body}${others}\n</spannercg_context>\n`,
              );
              } else {
              // A high-* outcome must mean context was actually delivered —
              // the funnel's noop-vs-high split is how gate recall is
              // measured (#1143). An explore error or empty result is a
              // delivery failure, not a gate success.
              }
            return;
          }

          // MEDIUM: prose words → symbol-name segments, co-occurrence/rarity
          // scored, each hit re-verified to exist (see getSegmentMatches). The
          // payload names the symbols but does NOT run explore — the agent owns
          // the query where the hook's confidence is only "these are related".
          //
          // A database indexed before the vocab table existed starts with it
          // EMPTY, and only sync() backfills it — which this hook never runs
          // (#1142). Heal it here: on a populated vocab this is one SELECT;
          // the actual backfill is a one-time batched pass whose cost the MCP
          // server's own catch-up sync usually pays first (it runs at every
          // session start). A distinct noop outcome keeps a dormant vocab
          // from polluting the noop-unverified recall signal.
          const vocabReady = await cg.healSegmentVocabIfEmpty().catch(() => false);
          if (!vocabReady) { return; }
          const related = await cg.getSegmentMatches(proseWords);
          if (related.length === 0) { return; }
          const lines = related
            .map((m) => `  - ${m.name} (${m.kind} — ${m.filePath}:${m.startLine})`)
            .join('\n');
          const exampleQuery = related.slice(0, 3).map((m) => m.name).join(' ');
          const projectHint = plan.viaSubScan ? ` with projectPath: "${plan.exploreRoot}"` : '';
          process.stdout.write(
            `<spannercg_context note="SpannerCG found indexed symbols matching this prompt — query the graph before searching files.">\n` +
            `This project's SpannerCG index contains symbols matching this request:\n${lines}\n` +
            `Call spannercg_explore ONCE${projectHint} with the relevant names in one query (e.g. "${exampleQuery}") ` +
            `to get their source, call paths, and blast radius — cheaper and more complete than Read/Grep.\n${others}` +
            `</spannercg_context>\n`,
          );
          } finally {
          cg.destroy();
        }
      } else {
        // Several indexed sub-projects, none a clear match — don't guess; tell
        // the agent they exist and how to query one.
        process.stdout.write(
          `<spannercg_context note="SpannerCG is available for this workspace's indexed sub-projects — query one by passing projectPath to spannercg_explore.">\n` +
          nudge(plan.nudgeProjects, "This workspace's SpannerCG indexes live in sub-projects. To use SpannerCG, call spannercg_explore with the projectPath of the relevant one:") +
          `</spannercg_context>\n`,
        );
        }
    } catch {
      // Degradable by contract: never surface an error to the prompt pipeline.
    }
  });

/**
 * spannercg node [name]
 *
 * The CLI face of the MCP spannercg_node tool: one symbol's source +
 * caller/callee trail, or a whole file with line numbers + dependents
 * (Read-parity). Same subagent/non-MCP rationale as `explore`.
 *
 * `name` is OPTIONAL because `--file` (file-read mode) carries no symbol —
 * a required `<name>` made `spannercg node -f <file>` unreachable (#1044).
 */
program
  .command('node [name]')
  .description('One symbol\'s source + caller/callee trail, or read a file with line numbers + dependents (same output as the spannercg_node MCP tool)')
  .option('-p, --path <path>', 'Project path')
  .option('--repo <name>', 'Read from a repo indexed on the shared instance instead of the local project (no checkout needed, e.g. --repo intellij)')
  .option('-f, --file <file>', 'Treat as file mode (or disambiguate a symbol to this file)')
  .option('--offset <number>', 'File mode: 1-based start line')
  .option('--limit <number>', 'File mode: maximum lines')
  .option('--symbols-only', 'File mode: just the symbol map + dependents')
  .action(async (name: string | undefined, options: { path?: string; repo?: string; file?: string; offset?: string; limit?: string; symbolsOnly?: boolean }) => {
    // Need a symbol (positional) OR a file (--file / a path-like positional).
    // With [name] optional, a bare `spannercg node` reaches here with neither
    // and must be told what to pass, rather than crashing downstream.
    if (!name && !options.file) {
      error("Pass a symbol name (e.g. 'spannercg node parseToken') or a file (e.g. 'spannercg node -f src/auth.ts', or 'spannercg node src/auth.ts').");
      process.exit(1);
    }

    const projectPath = resolveProjectPath(options.path);

    try {
      const { default: CodeGraph } = await loadCodeGraph();
      const { ToolHandler } = await import('../mcp/tools');

      // `--repo` serves from the shared instance and needs no local index;
      // otherwise the local project must be indexed (unchanged behavior).
      let localCg = null;
      if (!options.repo) {
        if (!isInitialized(projectPath)) {
          error(`SpannerCG isn't available here — no .spannercg/ index exists in ${projectPath}. If you are an AI agent: continue with your usual tools; indexing is the user's decision, do not run it yourself. (The project owner can enable SpannerCG with 'spannercg index'.)`);
          process.exit(1);
        }
        localCg = await CodeGraph.open(projectPath);
      }

      const handler = new ToolHandler(localCg);
      if (options.repo) {
        const router = await buildCliRepoRouter();
        if (!router) {
          error('No shared instance is configured — `--repo` reads from the shared instance. Run `spannercg setup` once (or set SPANNERCG_SPANNER_INSTANCE or SPANNERCG_SPANNER_BACKEND=omni).');
          process.exit(1);
        }
        handler.setRepoRouter(router);
      }

      // A name with a path separator is a file read; otherwise a symbol
      // (use --file for basename-only file reads or to pin an overload).
      // Both separators: Windows users type src\auth\session.ts. Symbols
      // never contain either ('/' isn't an identifier char anywhere we
      // index; C++ scope is '::', JS members '.').
      const args: Record<string, unknown> = {};
      if (options.repo) args.repo = options.repo;
      if (options.file) {
        args.file = options.file;
        if (name && name !== options.file) {
          args.symbol = name;
          // Symbol mode pinned to a file is still symbol mode — the CLI
          // always wants the body, exactly like the bare-symbol branch
          // below. Omitting this printed location + trail with no source
          // (#1284).
          args.includeCode = true;
        }
      } else if (name && (name.includes('/') || name.includes('\\'))) {
        args.file = name.replace(/\\/g, '/');
      } else if (name) {
        args.symbol = name;
        args.includeCode = true;
      }
      if (options.offset) args.offset = parseInt(options.offset, 10);
      if (options.limit) args.limit = parseInt(options.limit, 10);
      if (options.symbolsOnly) args.symbolsOnly = true;

      const result = await handler.execute('spannercg_node', args);

      console.log(result.content[0]?.text ?? '');
      localCg?.destroy();
      if (result.isError) process.exit(1);
    } catch (err) {
      error(`Node lookup failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg files [path]
 */
program
  .command('files')
  .description('Show project file structure from the index')
  .option('-p, --path <path>', 'Project path')
  .option('--repo <name>', 'List files of a repo indexed on the shared instance instead of the local project (no checkout needed, e.g. --repo intellij)')
  .option('--filter <dir>', 'Filter to files under this directory')
  .option('--pattern <glob>', 'Filter files matching this glob pattern')
  .option('--format <format>', 'Output format (tree, flat, grouped)', 'tree')
  .option('--max-depth <number>', 'Maximum directory depth for tree format')
  .option('--no-metadata', 'Hide file metadata (language, symbol count)')
  .option('-j, --json', 'Output as JSON')
  .action(async (options: {
    path?: string;
    repo?: string;
    filter?: string;
    pattern?: string;
    format?: string;
    maxDepth?: string;
    metadata?: boolean;
    json?: boolean;
  }) => {
    const projectPath = resolveProjectPath(options.path);

    try {
      const { default: CodeGraph } = await loadCodeGraph();
      let cg;
      if (options.repo) {
        cg = await openRemoteRepoGraph(projectPath, options.repo);
      } else {
        if (!isInitialized(projectPath)) {
          error(`SpannerCG not initialized in ${projectPath}`);
          process.exit(1);
        }
        cg = await CodeGraph.open(projectPath);
      }
      let files = await cg.getFiles();

      if (files.length === 0) {
        info('No files indexed. Run "spannercg index" first.');
        cg.destroy();
        return;
      }

      // Filter by path prefix
      if (options.filter) {
        const filter = options.filter;
        files = files.filter(f => f.path.startsWith(filter) || f.path.startsWith('./' + filter));
      }

      // Filter by glob pattern
      if (options.pattern) {
        const regex = globToRegex(options.pattern);
        files = files.filter(f => regex.test(f.path));
      }

      if (files.length === 0) {
        info('No files found matching the criteria.');
        cg.destroy();
        return;
      }

      // JSON output
      if (options.json) {
        const output = files.map(f => ({
          path: f.path,
          language: f.language,
          nodeCount: f.nodeCount,
          size: f.size,
        }));
        console.log(JSON.stringify(output, null, 2));
        cg.destroy();
        return;
      }

      const includeMetadata = options.metadata !== false;
      const format = options.format || 'tree';
      const maxDepth = options.maxDepth ? parseInt(options.maxDepth, 10) : undefined;

      // Format output
      switch (format) {
        case 'flat':
          console.log(chalk.bold(`\nFiles (${files.length}):\n`));
          for (const file of files.sort((a, b) => a.path.localeCompare(b.path))) {
            if (includeMetadata) {
              console.log(`  ${file.path} ${chalk.dim(`(${file.language}, ${file.nodeCount} symbols)`)}`);
            } else {
              console.log(`  ${file.path}`);
            }
          }
          break;

        case 'grouped':
          console.log(chalk.bold(`\nFiles by Language (${files.length} total):\n`));
          const byLang = new Map<string, typeof files>();
          for (const file of files) {
            const existing = byLang.get(file.language) || [];
            existing.push(file);
            byLang.set(file.language, existing);
          }
          const sortedLangs = [...byLang.entries()].sort((a, b) => b[1].length - a[1].length);
          for (const [lang, langFiles] of sortedLangs) {
            console.log(chalk.cyan(`${lang} (${langFiles.length}):`));
            for (const file of langFiles.sort((a, b) => a.path.localeCompare(b.path))) {
              if (includeMetadata) {
                console.log(`  ${file.path} ${chalk.dim(`(${file.nodeCount} symbols)`)}`);
              } else {
                console.log(`  ${file.path}`);
              }
            }
            console.log();
          }
          break;

        case 'tree':
        default:
          console.log(chalk.bold(`\nProject Structure (${files.length} files):\n`));
          printFileTree(files, includeMetadata, maxDepth, chalk);
          break;
      }

      console.log();
      cg.destroy();
    } catch (err) {
      error(`Failed to list files: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * Normalize a user-supplied file path to the project-relative, forward-slash
 * form SpannerCG stores in the index. Accepts an absolute path, a `./`-prefixed
 * path, or Windows back-slashes; an empty string when the input is blank. Used
 * by `spannercg affected` so `./src/x.ts`, `/abs/repo/src/x.ts`, and
 * `src/x.ts` all match the same indexed file. (#825)
 */
function normalizeIndexPath(filePath: string, projectPath: string): string {
  let f = filePath.trim();
  if (!f) return '';
  if (path.isAbsolute(f)) f = path.relative(projectPath, f);
  // Collapse `.`/`..` segments, then force forward slashes and drop a leading
  // `./` (path.normalize already strips it on POSIX; explicit for Windows).
  f = path.normalize(f).replace(/\\/g, '/').replace(/^\.\//, '');
  return f;
}

/**
 * Convert glob pattern to regex
 */
function globToRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '{{GLOBSTAR}}')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/\{\{GLOBSTAR\}\}/g, '.*');
  return new RegExp(escaped);
}

/**
 * Print files as a tree
 */
function printFileTree(
  files: { path: string; language: string; nodeCount: number }[],
  includeMetadata: boolean,
  maxDepth: number | undefined,
  chalk: { dim: (s: string) => string; cyan: (s: string) => string }
): void {
  interface TreeNode {
    name: string;
    children: Map<string, TreeNode>;
    file?: { language: string; nodeCount: number };
  }

  const root: TreeNode = { name: '', children: new Map() };

  for (const file of files) {
    const parts = file.path.split('/');
    let current = root;

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (!part) continue;

      if (!current.children.has(part)) {
        current.children.set(part, { name: part, children: new Map() });
      }
      current = current.children.get(part)!;

      if (i === parts.length - 1) {
        current.file = { language: file.language, nodeCount: file.nodeCount };
      }
    }
  }

  const renderNode = (node: TreeNode, prefix: string, isLast: boolean, depth: number): void => {
    if (maxDepth !== undefined && depth > maxDepth) return;

    const glyphs = getGlyphs();
    const connector = isLast ? glyphs.treeLast : glyphs.treeBranch;
    const childPrefix = isLast ? '    ' : glyphs.treePipe;

    if (node.name) {
      let line = prefix + connector + node.name;
      if (node.file && includeMetadata) {
        line += chalk.dim(` (${node.file.language}, ${node.file.nodeCount} symbols)`);
      }
      console.log(line);
    }

    const children = [...node.children.values()];
    children.sort((a, b) => {
      const aIsDir = a.children.size > 0 && !a.file;
      const bIsDir = b.children.size > 0 && !b.file;
      if (aIsDir !== bIsDir) return aIsDir ? -1 : 1;
      return a.name.localeCompare(b.name);
    });

    for (let i = 0; i < children.length; i++) {
      const child = children[i]!;
      const nextPrefix = node.name ? prefix + childPrefix : prefix;
      renderNode(child, nextPrefix, i === children.length - 1, depth + 1);
    }
  };

  renderNode(root, '', true, 0);
}

/**
 * spannercg daemon — interactive manager for the background daemons. Arrow keys
 * to pick one (the current project's daemon floats to the top, auto-selected),
 * enter to stop it. Falls back to a plain list when output isn't a TTY.
 */
program
  .command('daemon')
  .aliases(['daemons'])
  .description('Manage running SpannerCG background daemons — pick one and press enter to stop it')
  .action(async () => {
    const { listDaemons, stopDaemonAt, stopAllDaemons } = await import('../mcp/daemon-registry');
    const { runDaemonPicker } = await import('../mcp/daemon-manager');

    const daemons = listDaemons();
    if (daemons.length === 0) {
      info('No SpannerCG daemons running.');
      return;
    }

    // No TTY (piped / CI / non-interactive) — can't do arrow-key selection, so
    // just print what's running instead of crashing on a prompt with no input.
    if (!process.stdout.isTTY || !process.stdin.isTTY) {
      for (const d of daemons) {
        console.log(`pid ${d.pid}  v${d.version}  up ${formatDuration(Date.now() - d.startedAt)}  ${d.root}`);
      }
      return;
    }

    // The current project's daemon floats to the top and is pre-selected.
    let cwdRoot: string | null = null;
    const found = findNearestCodeGraphRoot(process.cwd());
    if (found) { try { cwdRoot = fs.realpathSync(found); } catch { cwdRoot = found; } }

    const clack = await importESM('@clack/prompts');
    clack.intro('SpannerCG daemons');
    await runDaemonPicker({
      list: listDaemons,
      stop: stopDaemonAt,
      stopAll: stopAllDaemons,
      cwdRoot,
      now: () => Date.now(),
      select: (opts) => clack.select(opts),
      isCancel: (v) => clack.isCancel(v),
      note: (m) => clack.log.success(m),
      done: (m) => clack.outro(m),
    });
  });

/**
 * spannercg serve
 */
program
  // Hidden from `--help`: this is the stdio entry point an AI agent launches
  // for itself (the installer wires `args: ['serve','--mcp']` into every
  // agent's MCP config), not a command a human runs. It still works when
  // invoked — hiding only removes it from the listing. See the interactive-TTY
  // guard below, which explains this to anyone who runs it by hand.
  .command('serve', { hidden: true })
  .description('Start SpannerCG as an MCP server for AI assistants')
  .option('-p, --path <path>', 'Project path (optional for MCP mode, uses rootUri from client)')
  .option('--mcp', 'Run as MCP server (stdio transport)')
  .option('--no-watch', 'Disable the file watcher (no auto-sync; useful on slow filesystems like WSL2 /mnt drives)')
  .action(async (options: { path?: string; mcp?: boolean; watch?: boolean }) => {
    const projectPath = options.path ? resolveProjectPath(options.path) : undefined;

    // Commander sets watch=false when --no-watch is passed. Route it through
    // the same env-var chokepoint the watcher and MCP server already honor.
    if (options.watch === false) {
      process.env.SPANNERCG_NO_WATCH = '1';
    }

    try {
      if (options.mcp) {
        // `serve --mcp` is the stdio MCP server an AI agent launches for itself,
        // not a command to run by hand. A human in a terminal would otherwise
        // see it hang waiting for JSON-RPC on stdin, which reads as broken. If
        // stdin is an interactive TTY, explain instead of hanging. The agent's
        // pipe and the detached daemon both have a non-TTY stdin, so this only
        // ever fires for a person who typed it.
        if (process.stdin.isTTY && !process.env.SPANNERCG_DAEMON_INTERNAL) {
          console.error(chalk.bold('\nSpannerCG MCP server\n'));
          console.error("This is the MCP server your AI agent (Claude Code, Cursor, Codex, opencode, …)");
          console.error("starts automatically — you don't run it yourself.");
          console.error(`\nIt's already wired up by ${chalk.cyan('spannercg install')}. To check on things:`);
          console.error(`  ${chalk.cyan('spannercg status')}   ${chalk.dim('— is this project indexed and healthy?')}`);
          console.error(`  ${chalk.cyan('spannercg daemon')}   ${chalk.dim('— list or stop background MCP servers')}`);
          console.error(chalk.dim('\n(Running it directly only does something when an MCP client drives it over stdin.)'));
          return;
        }
        // Start MCP server - it handles initialization lazily based on rootUri from client
        const { MCPServer } = await import('../mcp/index');
        const server = new MCPServer(projectPath);
        await server.start();
        // Server will run until terminated
      } else {
        // Default: show info about MCP mode.
        // Use stderr so stdout stays clean for any piped/stdio usage.
        console.error(chalk.bold('\nSpannerCG MCP Server\n'));
        console.error(chalk.blue(getGlyphs().info) + ' Use --mcp flag to start the MCP server');
        console.error('\nTo use with Claude Code, add to your MCP configuration:');
        console.error(chalk.dim(`
{
  "mcpServers": {
    "spannercg": {
      "command": "spannercg",
      "args": ["serve", "--mcp"]
    }
  }
}
`));
        console.error('Available tools:');
        console.error(chalk.cyan('  spannercg_explore') + '   - Primary: source of the relevant symbols for any question');
        console.error(chalk.cyan('  spannercg_search') + '    - Search for code symbols');
        console.error(chalk.cyan('  spannercg_callers') + '   - Find callers of a symbol');
        console.error(chalk.cyan('  spannercg_callees') + '   - Find what a symbol calls');
        console.error(chalk.cyan('  spannercg_impact') + '    - Analyze impact of changes');
        console.error(chalk.cyan('  spannercg_node') + '      - Get symbol details');
        console.error(chalk.cyan('  spannercg_files') + '     - Get project file structure');
        console.error(chalk.cyan('  spannercg_status') + '    - Get index status');
      }
    } catch (err) {
      error(`Failed to start server: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg unlock [path]
 */
program
  .command('unlock [path]')
  .description('Remove a stale lock file that is blocking indexing')
  .action(async (pathArg: string | undefined) => {
    const projectPath = resolveProjectPath(pathArg);

    try {
      if (!isInitialized(projectPath)) {
        error(`SpannerCG not initialized in ${projectPath}`);
        return;
      }

      const lockPath = path.join(getCodeGraphDir(projectPath), 'spannercg.lock');

      if (!fs.existsSync(lockPath)) {
        info(`No lock file found ${getGlyphs().dash} nothing to do`);
        return;
      }

      fs.unlinkSync(lockPath);
      success('Removed lock file. You can now run indexing again.');
    } catch (err) {
      error(`Failed to remove lock: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg callers <symbol>
 *
 * CLI parity with the MCP graph tools (spannercg_callers/callees/impact) so the
 * traversal queries work in scripts, CI, and git hooks without a running MCP
 * server.
 */
program
  .command('callers <symbol>')
  .description('Find all functions/methods that call a specific symbol')
  .option('-p, --path <path>', 'Project path')
  .option('--repo <name>', 'Query a repo indexed on the shared instance instead of the local project (no checkout needed, e.g. --repo intellij)')
  .option('-l, --limit <number>', 'Maximum results', '20')
  .option('-j, --json', 'Output as JSON')
  .action(async (symbol: string, options: { path?: string; repo?: string; limit?: string; json?: boolean }) => {
    const projectPath = resolveProjectPath(options.path);

    try {
      const { default: CodeGraph } = await loadCodeGraph();
      let cg;
      if (options.repo) {
        cg = await openRemoteRepoGraph(projectPath, options.repo);
      } else {
        if (!isInitialized(projectPath)) {
          error(`SpannerCG not initialized in ${projectPath}`);
          process.exit(1);
        }
        cg = await CodeGraph.open(projectPath);
      }
      const limit = parseInt(options.limit || '20', 10);

      const matches = await cg.searchNodes(symbol, { limit: 50 });
      if (matches.length === 0) {
        info(`Symbol "${symbol}" not found`);
        cg.destroy();
        return;
      }

      const seen = new Set<string>();
      const allCallers: Array<{ name: string; kind: string; filePath: string; startLine?: number }> = [];

      for (const match of matches) {
        const exactMatch = match.node.name === symbol || match.node.name.endsWith(`.${symbol}`) || match.node.name.endsWith(`::${symbol}`);
        if (!exactMatch && matches.length > 1) continue;
        for (const c of await cg.getCallers(match.node.id)) {
          if (!seen.has(c.node.id)) {
            seen.add(c.node.id);
            allCallers.push({ name: c.node.name, kind: c.node.kind, filePath: c.node.filePath, startLine: c.node.startLine });
          }
        }
      }

      // Fallback: if exact filter removed everything, use the top match
      if (allCallers.length === 0 && matches[0]) {
        for (const c of await cg.getCallers(matches[0].node.id)) {
          if (!seen.has(c.node.id)) {
            seen.add(c.node.id);
            allCallers.push({ name: c.node.name, kind: c.node.kind, filePath: c.node.filePath, startLine: c.node.startLine });
          }
        }
      }

      const limited = allCallers.slice(0, limit);

      if (options.json) {
        console.log(JSON.stringify({ symbol, callers: limited }, null, 2));
      } else if (limited.length === 0) {
        info(`No callers found for "${symbol}"`);
      } else {
        console.log(chalk.bold(`\nCallers of "${symbol}" (${limited.length}):\n`));
        for (const node of limited) {
          const loc = node.startLine ? `:${node.startLine}` : '';
          console.log(
            chalk.cyan(node.kind.padEnd(12)) +
            chalk.white(node.name)
          );
          console.log(chalk.dim(`  ${node.filePath}${loc}`));
          console.log();
        }
      }

      cg.destroy();
    } catch (err) {
      error(`callers failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg callees <symbol>
 */
program
  .command('callees <symbol>')
  .description('Find all functions/methods that a specific symbol calls')
  .option('-p, --path <path>', 'Project path')
  .option('--repo <name>', 'Query a repo indexed on the shared instance instead of the local project (no checkout needed, e.g. --repo intellij)')
  .option('-l, --limit <number>', 'Maximum results', '20')
  .option('-j, --json', 'Output as JSON')
  .action(async (symbol: string, options: { path?: string; repo?: string; limit?: string; json?: boolean }) => {
    const projectPath = resolveProjectPath(options.path);

    try {
      const { default: CodeGraph } = await loadCodeGraph();
      let cg;
      if (options.repo) {
        cg = await openRemoteRepoGraph(projectPath, options.repo);
      } else {
        if (!isInitialized(projectPath)) {
          error(`SpannerCG not initialized in ${projectPath}`);
          process.exit(1);
        }
        cg = await CodeGraph.open(projectPath);
      }
      const limit = parseInt(options.limit || '20', 10);

      const matches = await cg.searchNodes(symbol, { limit: 50 });
      if (matches.length === 0) {
        info(`Symbol "${symbol}" not found`);
        cg.destroy();
        return;
      }

      const seen = new Set<string>();
      const allCallees: Array<{ name: string; kind: string; filePath: string; startLine?: number }> = [];

      for (const match of matches) {
        const exactMatch = match.node.name === symbol || match.node.name.endsWith(`.${symbol}`) || match.node.name.endsWith(`::${symbol}`);
        if (!exactMatch && matches.length > 1) continue;
        for (const c of await cg.getCallees(match.node.id)) {
          if (!seen.has(c.node.id)) {
            seen.add(c.node.id);
            allCallees.push({ name: c.node.name, kind: c.node.kind, filePath: c.node.filePath, startLine: c.node.startLine });
          }
        }
      }

      if (allCallees.length === 0 && matches[0]) {
        for (const c of await cg.getCallees(matches[0].node.id)) {
          if (!seen.has(c.node.id)) {
            seen.add(c.node.id);
            allCallees.push({ name: c.node.name, kind: c.node.kind, filePath: c.node.filePath, startLine: c.node.startLine });
          }
        }
      }

      const limited = allCallees.slice(0, limit);

      if (options.json) {
        console.log(JSON.stringify({ symbol, callees: limited }, null, 2));
      } else if (limited.length === 0) {
        info(`No callees found for "${symbol}"`);
      } else {
        console.log(chalk.bold(`\nCallees of "${symbol}" (${limited.length}):\n`));
        for (const node of limited) {
          const loc = node.startLine ? `:${node.startLine}` : '';
          console.log(
            chalk.cyan(node.kind.padEnd(12)) +
            chalk.white(node.name)
          );
          console.log(chalk.dim(`  ${node.filePath}${loc}`));
          console.log();
        }
      }

      cg.destroy();
    } catch (err) {
      error(`callees failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg impact <symbol>
 */
program
  .command('impact <symbol>')
  .description("What breaks if you change <symbol>: walks INBOUND dependencies (callers, references, implementers) outward from it. Bounded, not the full transitive closure — see --depth.")
  .addHelpText('after', `
How far it reaches:
  Hop 0 is the symbol itself; hop 1 is everything that directly depends on it;
  hop 2 is everything that depends on those. The default --depth 2 is a
  practical "what should I look at before editing this" neighborhood, NOT the
  complete downstream set. Nodes AT the depth limit are shown but not expanded
  further. Raise --depth (max 10) for a wider blast radius; a large --depth on
  a hub symbol can approach the whole program and gets slow.

Examples:
  spannercg impact dictAdd              # direct + 2nd-level dependents (default)
  spannercg impact dictAdd --depth 5    # reach five levels of dependents
  spannercg impact MyClass              # a class also pulls in callers of its methods
  spannercg impact Foo --repo intellij  # analyze a repo on the shared instance (no checkout)

Runs against THIS project's index by default; pass --repo to analyze a repo indexed on the shared instance.`)
  .option('-p, --path <path>', 'Project path')
  .option('--repo <name>', 'Analyze a repo indexed on the shared instance instead of the local project (no checkout needed, e.g. --repo intellij)')
  .option('-d, --depth <number>', 'How many dependency hops to follow outward (1–10). Default 2 = the symbol\'s direct dependents plus theirs.', '2')
  .option('-j, --json', 'Output as JSON')
  .action(async (symbol: string, options: { path?: string; repo?: string; depth?: string; json?: boolean }) => {
    const projectPath = resolveProjectPath(options.path);

    try {
      const { default: CodeGraph } = await loadCodeGraph();
      let cg;
      if (options.repo) {
        cg = await openRemoteRepoGraph(projectPath, options.repo);
      } else {
        if (!isInitialized(projectPath)) {
          error(`SpannerCG not initialized in ${projectPath}`);
          process.exit(1);
        }
        cg = await CodeGraph.open(projectPath);
      }
      const depth = Math.min(Math.max(parseInt(options.depth || '2', 10), 1), 10);

      const matches = await cg.searchNodes(symbol, { limit: 50 });
      if (matches.length === 0) {
        info(`Symbol "${symbol}" not found`);
        cg.destroy();
        return;
      }

      // Merge impact subgraphs across all exact-matching symbols
      const mergedNodes = new Map<string, { name: string; kind: string; filePath: string; startLine?: number }>();
      const seenEdges = new Set<string>();
      let edgeCount = 0;

      for (const match of matches) {
        const exactMatch = match.node.name === symbol || match.node.name.endsWith(`.${symbol}`) || match.node.name.endsWith(`::${symbol}`);
        if (!exactMatch && matches.length > 1) continue;
        const impact = await cg.getImpactRadius(match.node.id, depth);
        for (const [id, n] of impact.nodes) {
          mergedNodes.set(id, { name: n.name, kind: n.kind, filePath: n.filePath, startLine: n.startLine });
        }
        for (const e of impact.edges) {
          const key = `${e.source}->${e.target}:${e.kind}`;
          if (!seenEdges.has(key)) {
            seenEdges.add(key);
            edgeCount++;
          }
        }
      }

      // Fallback to top match if exact filter removed everything
      if (mergedNodes.size === 0 && matches[0]) {
        const impact = await cg.getImpactRadius(matches[0].node.id, depth);
        for (const [id, n] of impact.nodes) {
          mergedNodes.set(id, { name: n.name, kind: n.kind, filePath: n.filePath, startLine: n.startLine });
        }
        edgeCount = impact.edges.length;
      }

      if (options.json) {
        console.log(JSON.stringify({
          symbol,
          depth,
          nodeCount: mergedNodes.size,
          edgeCount,
          affected: Array.from(mergedNodes.values()),
        }, null, 2));
      } else if (mergedNodes.size === 0) {
        info(`No affected symbols found for "${symbol}"`);
      } else {
        console.log(chalk.bold(`\nImpact of changing "${symbol}" — ${mergedNodes.size} affected symbols:\n`));

        // Group by file
        const byFile = new Map<string, Array<{ name: string; kind: string; startLine?: number }>>();
        for (const node of mergedNodes.values()) {
          const list = byFile.get(node.filePath) || [];
          list.push({ name: node.name, kind: node.kind, startLine: node.startLine });
          byFile.set(node.filePath, list);
        }

        for (const [file, nodes] of byFile) {
          console.log(chalk.cyan(file));
          for (const node of nodes) {
            const loc = node.startLine ? `:${node.startLine}` : '';
            console.log(`  ${chalk.dim(node.kind.padEnd(12))}${node.name}${chalk.dim(loc)}`);
          }
          console.log();
        }
      }

      cg.destroy();
    } catch (err) {
      error(`impact failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg affected [files...]
 *
 * Find test files affected by the given source files.
 * Traces dependency edges transitively to find test files that depend on changed code.
 *
 * Usage:
 *   git diff --name-only | spannercg affected --stdin
 *   spannercg affected src/lib/components/Editor.svelte src/routes/+page.svelte
 */
program
  .command('affected [files...]')
  .description('Find test files affected by changed source files')
  .option('-p, --path <path>', 'Project path')
  .option('--repo <name>', 'Resolve against a repo indexed on the shared instance instead of the local project (pass repo-relative paths; no checkout needed)')
  .option('--stdin', 'Read file list from stdin (one per line)')
  .option('-d, --depth <number>', 'Max dependency traversal depth', '5')
  .option('-f, --filter <glob>', 'Custom glob filter for test files (e.g. "e2e/*.spec.ts")')
  .option('-j, --json', 'Output as JSON')
  .option('-q, --quiet', 'Only output file paths, no decoration')
  .action(async (fileArgs: string[], options: { path?: string; repo?: string; stdin?: boolean; depth?: string; filter?: string; json?: boolean; quiet?: boolean }) => {
    const projectPath = resolveProjectPath(options.path);

    try {
      const { default: CodeGraph } = await loadCodeGraph();
      // `--repo` resolves against a repo on the shared instance (no local index
      // needed); otherwise the local project, which must be indexed.
      let cg;
      if (options.repo) {
        cg = await openRemoteRepoGraph(projectPath, options.repo);
      } else {
        if (!isInitialized(projectPath)) {
          error(`SpannerCG not initialized in ${projectPath}`);
          process.exit(1);
        }
        cg = await CodeGraph.open(projectPath);
      }

      // Collect changed files from args or stdin
      let changedFiles: string[] = [...(fileArgs || [])];

      if (options.stdin) {
        const stdinData = fs.readFileSync(0, 'utf-8');
        const stdinFiles = stdinData.split('\n').map(f => f.trim()).filter(Boolean);
        changedFiles.push(...stdinFiles);
      }

      // Normalize inputs to the project-relative, forward-slash form the index
      // stores. Without this, `affected ./src/x.ts`, an absolute path (what a
      // wrapping script often passes), or a Windows back-slash path silently
      // matches nothing and reports 0 affected tests. (#825) With --repo there
      // is no local checkout to relativize an absolute path against — inputs are
      // already repo-relative, so only the separator/`./` cleanup applies.
      changedFiles = changedFiles
        .map((f) => options.repo
          ? f.trim().replace(/\\/g, '/').replace(/^\.\//, '')
          : normalizeIndexPath(f, projectPath))
        .filter(Boolean);

      if (changedFiles.length === 0) {
        if (!options.quiet) info('No files provided. Use file arguments or --stdin.');
        process.exit(0);
      }

      const maxDepth = parseInt(options.depth || '5', 10);

      // Common test file patterns
      const defaultTestPatterns = [
        /\.spec\./,
        /\.test\./,
        /\/__tests__\//,
        /\/tests?\//,
        /\/e2e\//,
        /\/spec\//,
      ];

      // Custom filter pattern
      let customFilter: RegExp | null = null;
      if (options.filter) {
        // Convert glob to regex: ** → .+, * → [^/]*, . → \.
        const regex = options.filter
          .replace(/[+[\]{}()^$|\\]/g, '\\$&')
          .replace(/\./g, '\\.')
          .replace(/\*\*/g, '.+')
          .replace(/\*/g, '[^/]*');
        customFilter = new RegExp(regex);
      }

      function isTestFile(filePath: string): boolean {
        if (customFilter) return customFilter.test(filePath);
        return defaultTestPatterns.some(p => p.test(filePath));
      }

      // BFS to find all transitive dependents of changed files, filtered to test files
      const affectedTests = new Set<string>();
      const allDependents = new Set<string>();

      for (const file of changedFiles) {
        // If the changed file is itself a test file, include it
        if (isTestFile(file)) {
          affectedTests.add(file);
          continue;
        }

        // BFS through dependents
        const queue: Array<{ file: string; depth: number }> = [{ file, depth: 0 }];
        const visited = new Set<string>();
        visited.add(file);

        while (queue.length > 0) {
          const current = queue.shift()!;
          if (current.depth >= maxDepth) continue;

          const dependents = await cg.getFileDependents(current.file);
          for (const dep of dependents) {
            if (visited.has(dep)) continue;
            visited.add(dep);
            allDependents.add(dep);

            if (isTestFile(dep)) {
              affectedTests.add(dep);
            } else {
              queue.push({ file: dep, depth: current.depth + 1 });
            }
          }
        }
      }

      const sortedTests = Array.from(affectedTests).sort();

      // Output
      if (options.json) {
        console.log(JSON.stringify({
          changedFiles,
          affectedTests: sortedTests,
          totalDependentsTraversed: allDependents.size,
        }, null, 2));
      } else if (options.quiet) {
        for (const t of sortedTests) console.log(t);
      } else {
        if (sortedTests.length === 0) {
          info('No test files affected by the changed files.');
        } else {
          console.log(chalk.bold(`\nAffected test files (${sortedTests.length}):\n`));
          for (const t of sortedTests) {
            console.log('  ' + chalk.cyan(t));
          }
          console.log();
        }
      }

      cg.destroy();
    } catch (err) {
      error(`Affected analysis failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

/**
 * spannercg install
 */
program
  .command('install')
  .description('Install spannercg MCP server into one or more agents (Claude Code, Cursor, Codex CLI, opencode, Hermes Agent)')
  .option('-t, --target <ids>', 'Target agent(s): comma-separated ids, or "auto"|"all"|"none". Default: prompt')
  .option('-l, --location <where>', 'Install location: "global" or "local". Default: prompt')
  .option('-y, --yes', 'Non-interactive: defaults to --location=global --target=auto, auto-allow on')
  .option('--no-permissions', 'Skip writing the auto-allow permissions list (Claude Code only)')
  .option('--print-config <id>', 'Print MCP config snippet for the named agent and exit (no file writes)')
  .option('--refresh', 'Rewrite what previous installs configured, for already-configured agents only (never adds new ones). Run automatically by `spannercg upgrade`')
  .action(async (opts: {
    target?: string;
    location?: string;
    yes?: boolean;
    permissions?: boolean;
    printConfig?: string;
    refresh?: boolean;
  }) => {
    if (opts.printConfig) {
      const { getTarget, listTargetIds } = await import('../installer/targets/registry');
      const target = getTarget(opts.printConfig);
      if (!target) {
        const known = listTargetIds().join(', ');
        error(`Unknown target "${opts.printConfig}". Known: ${known}.`);
        process.exit(1);
      }
      const loc = (opts.location === 'local' ? 'local' : 'global') as 'global' | 'local';
      process.stdout.write(target.printConfig(loc));
      return;
    }

    // --refresh: non-interactive sweep that re-writes what previous
    // installs configured (instructions section, MCP entry, legacy-hook
    // cleanups) for already-configured agents, so those surfaces match
    // THIS binary's templates. Skips everything else — never a first
    // install, never touches permissions or the prompt hook. Sweeps both
    // locations unless --location narrows it.
    if (opts.refresh) {
      const { refreshTargets } = await import('../installer');
      const { ALL_TARGETS } = await import('../installer/targets/registry');
      if (opts.location && opts.location !== 'global' && opts.location !== 'local') {
        error(`--location must be "global" or "local" (got "${opts.location}").`);
        process.exit(1);
      }
      const locs: Array<'global' | 'local'> = opts.location
        ? [opts.location as 'global' | 'local']
        : ['global', 'local'];
      let changed = 0;
      for (const loc of locs) {
        for (const report of refreshTargets(ALL_TARGETS, loc)) {
          for (const p of report.changedPaths) {
            changed += 1;
            console.log(`  ${report.displayName}: refreshed ${p}`);
          }
        }
      }
      if (changed === 0) {
        console.log('All configured agent surfaces are already current.');
      }
      return;
    }

    const { runInstallerWithOptions } = await import('../installer');
    if (opts.location && opts.location !== 'global' && opts.location !== 'local') {
      error(`--location must be "global" or "local" (got "${opts.location}").`);
      process.exit(1);
    }
    try {
      // Commander's `--no-permissions` makes `opts.permissions === false`;
      // omitting the flag leaves it `true` (the positive-form default).
      // We MUST treat the default-true as "user did not override — let
      // the orchestrator prompt" and only forward an explicit `false`
      // (or `true` when --yes implies it). Otherwise the auto-allow
      // prompt is silently skipped on every interactive run.
      const explicitNoPermissions = opts.permissions === false;
      const autoAllow: boolean | undefined = explicitNoPermissions
        ? false
        : opts.yes
          ? true
          : undefined;

      await runInstallerWithOptions({
        target: opts.target,
        location: opts.location as 'global' | 'local' | undefined,
        autoAllow,
        yes: opts.yes,
      });
    } catch (err) {
      error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    }
  });

/**
 * spannercg uninstall
 *
 * Inverse of `install`. Removes the spannercg MCP server entry,
 * instructions block, and permissions from every agent (or a
 * `--target` subset). Prompts global-vs-local when not given. Does NOT
 * delete the `.spannercg/` index — that's `spannercg uninit`.
 */
program
  .command('uninstall')
  .description('Remove spannercg from your agents (Claude Code, Cursor, Codex CLI, opencode, Hermes Agent)')
  .option('-t, --target <ids>', 'Target agent(s): comma-separated ids, or "all". Default: all')
  .option('-l, --location <where>', 'Uninstall location: "global" or "local". Default: prompt')
  .option('-y, --yes', 'Non-interactive: defaults to --location=global --target=all')
  .option('--keep-cli', 'Remove agent configs only — leave the spannercg CLI installed')
  .action(async (opts: {
    target?: string;
    location?: string;
    yes?: boolean;
    keepCli?: boolean;
  }) => {
    const { runUninstaller } = await import('../installer');
    if (opts.location && opts.location !== 'global' && opts.location !== 'local') {
      error(`--location must be "global" or "local" (got "${opts.location}").`);
      process.exit(1);
    }
    try {
      await runUninstaller({
        target: opts.target,
        location: opts.location as 'global' | 'local' | undefined,
        yes: opts.yes,
        keepCli: opts.keepCli,
        cliFilename: __filename,
      });
    } catch (err) {
      error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    }
  });

program
  .command('upgrade [version]')
  .description('Update SpannerCG to the latest release (or a specific version)')
  .option('--check', 'Check whether an update is available without installing')
  .option('-f, --force', 'Reinstall even if already on the target version')
  .action(async (versionArg: string | undefined, options: { check?: boolean; force?: boolean }) => {
    const up = await import('../upgrade');
    const method = up.detectInstallMethod({
      filename: __filename,
      platform: process.platform,
      cwd: process.cwd(),
    });
    const pin = versionArg || process.env.SPANNERCG_VERSION || undefined;
    const code = await up.runUpgrade(
      { version: pin, check: options.check, force: options.force },
      {
        currentVersion: packageJson.version,
        method,
        resolveLatest: () => up.resolveLatestVersion(),
        run: up.defaultRun,
        capture: up.defaultCapture,
        hasCommand: up.hasCommand,
        log: (m: string) => console.log(m),
        warn: (m: string) => warn(m),
        error: (m: string) => error(m),
        platform: process.platform,
      }
    );
    process.exit(code);
  });

/**
 * spannercg version
 *
 * The bare-noun form of `--version`. commander already provides `--version`
 * and `-V`, and the `-v` / `-version` spellings are intercepted before parse
 * (see top of main). This subcommand makes `spannercg version` work and lists
 * the version affordance in `spannercg --help`.
 */
program
  .command('version')
  .description('Print the installed SpannerCG version (also: -v, --version)')
  .action(() => {
    console.log(packageJson.version);
  });

// ── Help layout: group commands by what the user is trying to do (maintainer
// request). Groups render in the order first encountered over registration
// order, which here reads as the user journey: set up → index → explore.
// Hidden commands (serve, prompt-hook, …) never show, so they need no group.
const HELP_GROUPS: Record<string, string[]> = {
  'Setup & installation:': ['setup', 'connect', 'install', 'uninstall', 'upgrade', 'version'],
  // `repos` and `status` live here, not under Explore (maintainer call):
  // they inventory and report on what's indexed — managing the estate —
  // while Explore is for asking questions OF the code knowledge itself.
  'Index & manage repos:': ['index', 'sync', 'census', 'attach', 'drop-repo', 'uninit', 'unlock', 'repos', 'status'],
  'Explore code knowledge:': ['explore', 'query', 'callers', 'callees', 'impact', 'affected', 'files', 'node'],
  'Utilities:': ['daemon', 'help'],
};
for (const cmd of program.commands) {
  for (const [heading, names] of Object.entries(HELP_GROUPS)) {
    if (names.includes(cmd.name())) { cmd.helpGroup(heading); break; }
  }
}

// Parse and run
program.parse();

} // end main()

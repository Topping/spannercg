/**
 * `spannercg setup --backend postgres` & `spannercg connect --backend postgres`.
 *
 * Configures THIS MACHINE for a self-hosted or AWS RDS / Aurora PostgreSQL 18+
 * backend (`REQ-PAR-01..02`, `REQ-AWS-01..03`, `REQ-SEC-01..03`):
 *  - Makes zero `gcloud` or Google Cloud SDK calls.
 *  - Validates PostgreSQL URLs, server version (`>= 18`), and role privileges
 *    (actionable `GRANT CONNECT, CREATE ON DATABASE ...` SQL hints for writers;
 *    least-privilege `USAGE` + `SELECT` probes with zero DDL for read-only
 *    attached engineers via `spannercg connect`).
 *  - Bootstraps the shared catalog schema (`codegraph_registry` or custom
 *    `--registry-db`) during `setup`.
 *  - Persists ONLY non-secret coordinates to `~/.config/spannercg/config.json`
 *    via `stripPostgresUrlCredentials` (`REQ-SEC-02`: plaintext passwords never
 *    touch disk).
 */

import {
  ALLOWED_PG_SSL_MODES,
  parsePostgresWhatwgUrl,
  redactPostgresError,
  redactPostgresUrl,
  stripPostgresUrlCredentials,
  toPgRegistrySchema,
  validatePostgresUrl,
} from '../backends/postgres/pg-ident';
import {
  checkPostgresSetupPreflight,
  classifyPostgresPreflightError,
  postgresAuthErrorHint,
  type PostgresSetupPreflightResult,
} from '../backends/postgres/postgres-preflight';
import {
  SpannerConfigError,
  formatSpannerBackendLabel,
  type SpannerBackendKind,
  type SpannerConnectionProfile,
} from '../db/connection-profile';
import {
  REGISTRY_DEFAULT_DATABASE,
  type RegistryConfig,
  type RegistryRepoRow,
} from '../registry/registry-store';
import type { GlobalSpannerConfig } from './global-config';

export const DEFAULT_POSTGRES_PLACEHOLDER_URL = 'postgresql://localhost:5432/spannercg';
export const POSTGRES_CANCEL = Symbol('postgres-setup-cancel');

export interface PostgresPrompter {
  intro(msg: string): void;
  outro(msg: string): void;
  info(msg: string): void;
  error(msg: string): void;
  note?(body: string, title?: string): void;
  text(opts: {
    message: string;
    initialValue?: string;
    placeholder?: string;
  }): Promise<string | symbol>;
  password?(opts: { message: string }): Promise<string | symbol>;
  confirm(opts: { message: string; initialValue?: boolean }): Promise<boolean | symbol>;
  task<T>(start: string, work: () => Promise<T>): Promise<T>;
}

export interface DiscretePostgresCoords {
  host?: string;
  port?: string | number;
  database?: string;
  user?: string;
  sslMode?: string;
}

/**
 * Build a non-secret `postgresql://` coordinate URL from discrete options or
 * standard libpq `PGHOST`/`PGPORT`/`PGDATABASE`/`PGUSER`/`PGSSLMODE` environment
 * variables. Returns `null` when neither `opts.host` nor `env.PGHOST` is set.
 *
 * `PGPASSWORD` is intentionally never embedded in the returned URL string so
 * credentials stay out of machine config and logs (`pg-pool.ts` reads
 * `PGPASSWORD` / `SPANNERCG_POSTGRES_PASSWORD_CMD` directly at runtime).
 */
export function buildPostgresUrlFromDiscrete(
  opts?: DiscretePostgresCoords,
  env: NodeJS.ProcessEnv = process.env
): string | null {
  const host = opts?.host?.trim() || env.PGHOST?.trim();
  if (!host) return null;

  const rawPort =
    opts?.port !== undefined && String(opts.port).trim() !== ''
      ? String(opts.port).trim()
      : env.PGPORT?.trim() || '5432';
  const portNum = Number(rawPort);
  if (!/^\d+$/.test(rawPort) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new SpannerConfigError(
      `Invalid PostgreSQL port "${redactPostgresUrl(rawPort)}": port must be between 1 and 65535.`
    );
  }

  const database = opts?.database?.trim() || env.PGDATABASE?.trim() || 'spannercg';
  const user = opts?.user?.trim() || env.PGUSER?.trim() || undefined;
  const sslMode = (opts?.sslMode?.trim() || env.PGSSLMODE?.trim() || '').toLowerCase();
  if (sslMode && !ALLOWED_PG_SSL_MODES.has(sslMode)) {
    throw new SpannerConfigError(
      `Unsupported PostgreSQL sslmode "${redactPostgresUrl(sslMode)}": expected one of ${[...ALLOWED_PG_SSL_MODES].join(', ')}.`
    );
  }

  const userPrefix = user ? `${encodeURIComponent(user)}@` : '';
  const dbPath = encodeURIComponent(database);
  const query = sslMode ? `?sslmode=${encodeURIComponent(sslMode)}` : '';

  if (host.startsWith('/')) {
    const socketParams = new URLSearchParams();
    socketParams.set('host', host);
    if (rawPort !== '5432') socketParams.set('port', rawPort);
    if (sslMode) socketParams.set('sslmode', sslMode);
    return `postgresql://${userPrefix}/${dbPath}?${socketParams.toString()}`;
  }

  const cleanHost = host.replace(/^\[(.+)\]$/, '$1');
  const formattedHost = cleanHost.includes(':') ? `[${cleanHost}]` : cleanHost;
  return `postgresql://${userPrefix}${formattedHost}:${rawPort}/${dbPath}${query}`;
}

export interface PostgresSetupCliFlags {
  backend?: string;
  postgresUrl?: string;
  project?: string;
  instance?: string;
  registryDb?: string;
  reconfigure?: boolean;
  provision?: boolean;
  hasOmniTarget?: boolean;
}

export type PostgresFlagValidation =
  | { handled: false }
  | { handled: true; ok: true }
  | { handled: true; ok: false; error: string };

function hasPostgresEnvIntent(env: NodeJS.ProcessEnv): boolean {
  const b = env.SPANNERCG_SPANNER_BACKEND?.trim().toLowerCase() || env.SPANNERCG_BACKEND?.trim().toLowerCase();
  if (b === 'postgres') return true;
  if (b && b !== 'postgres') return false;
  return Boolean(env.SPANNERCG_POSTGRES_URL?.trim());
}

/**
 * Validate `spannercg setup` CLI flags for PostgreSQL mode and conflict errors.
 * Returns `{ handled: false }` when the invocation belongs to Cloud or Omni setup.
 */
export function validatePostgresSetupFlags(
  flags: PostgresSetupCliFlags,
  env: NodeJS.ProcessEnv = process.env,
  existing?: GlobalSpannerConfig
): PostgresFlagValidation {
  const backend = flags.backend?.trim().toLowerCase();
  const hasPgUrl = Boolean(flags.postgresUrl?.trim());
  const hasCloudFlags = Boolean(
    flags.project?.trim() || flags.instance?.trim() || flags.provision
  );
  const hasOmniTarget = Boolean(flags.hasOmniTarget);

  if (
    backend !== undefined &&
    backend !== '' &&
    backend !== 'cloud' &&
    backend !== 'omni' &&
    backend !== 'postgres'
  ) {
    return {
      handled: true,
      ok: false,
      error: `Invalid --backend="${redactPostgresUrl(String(flags.backend))}". Expected "cloud", "omni", or "postgres".`,
    };
  }

  if (hasPgUrl && backend && backend !== 'postgres') {
    return {
      handled: true,
      ok: false,
      error:
        `Cannot combine --backend ${flags.backend} with --postgres-url. ` +
        'Use --backend postgres with --postgres-url.',
    };
  }

  const explicitPg = backend === 'postgres' || hasPgUrl;
  const implicitPg =
    !backend &&
    !hasCloudFlags &&
    !hasOmniTarget &&
    !hasPgUrl &&
    (hasPostgresEnvIntent(env) || (!flags.reconfigure && existing?.backend === 'postgres'));

  if (!explicitPg && !implicitPg) {
    return { handled: false };
  }

  if (hasCloudFlags) {
    return {
      handled: true,
      ok: false,
      error:
        'Cannot combine PostgreSQL setup (--backend postgres / --postgres-url) with Cloud Spanner flags (--project, --instance, --provision).',
    };
  }

  if (hasOmniTarget) {
    return {
      handled: true,
      ok: false,
      error:
        'Cannot combine PostgreSQL setup (--backend postgres / --postgres-url) with --endpoint. ' +
        'Pass a PostgreSQL URI via --postgres-url or SPANNERCG_POSTGRES_URL.',
    };
  }

  if (hasPgUrl) {
    try {
      validatePostgresUrl(flags.postgresUrl!.trim(), SpannerConfigError);
    } catch (err) {
      return {
        handled: true,
        ok: false,
        error: redactPostgresError(err).message,
      };
    }
  }

  if (flags.registryDb?.trim()) {
    try {
      toPgRegistrySchema(flags.registryDb.trim());
    } catch (err) {
      return {
        handled: true,
        ok: false,
        error: redactPostgresError(err).message,
      };
    }
  }

  return { handled: true, ok: true };
}

export interface PostgresConnectCliFlags {
  backend?: string;
  postgresUrl?: string;
  project?: string;
  instance?: string;
  registryDatabase?: string;
  reconfigure?: boolean;
}

/**
 * Validate `spannercg connect` CLI flags for PostgreSQL engineer-attach mode.
 * Returns `{ handled: false }` when the invocation belongs to Cloud Spanner connect.
 */
export function validatePostgresConnectFlags(
  flags: PostgresConnectCliFlags,
  env: NodeJS.ProcessEnv = process.env,
  existing?: GlobalSpannerConfig
): PostgresFlagValidation {
  const backend = flags.backend?.trim().toLowerCase();
  const hasPgUrl = Boolean(flags.postgresUrl?.trim());
  const hasCloudFlags = Boolean(flags.project?.trim() || flags.instance?.trim());

  if (backend === 'omni') {
    return {
      handled: true,
      ok: false,
      error:
        'Local Spanner Omni is single-machine only; run `spannercg setup --backend omni` instead of `spannercg connect`.',
    };
  }

  if (backend !== undefined && backend !== '' && backend !== 'cloud' && backend !== 'postgres') {
    return {
      handled: true,
      ok: false,
      error: `Invalid --backend="${redactPostgresUrl(String(flags.backend))}". Expected "cloud" or "postgres".`,
    };
  }

  if (hasPgUrl && backend && backend !== 'postgres') {
    return {
      handled: true,
      ok: false,
      error:
        `Cannot combine --backend ${flags.backend} with --postgres-url. ` +
        'Use --backend postgres with --postgres-url.',
    };
  }

  const explicitPg = backend === 'postgres' || hasPgUrl;
  const implicitPg =
    !backend &&
    !hasCloudFlags &&
    !hasPgUrl &&
    (hasPostgresEnvIntent(env) || existing?.backend === 'postgres');

  if (!explicitPg && !implicitPg) {
    return { handled: false };
  }

  if (hasCloudFlags) {
    return {
      handled: true,
      ok: false,
      error:
        'Cannot combine PostgreSQL connect (--backend postgres / --postgres-url) with Cloud Spanner flags (--project, --instance).',
    };
  }

  if (hasPgUrl) {
    try {
      validatePostgresUrl(flags.postgresUrl!.trim(), SpannerConfigError);
    } catch (err) {
      return {
        handled: true,
        ok: false,
        error: redactPostgresError(err).message,
      };
    }
  }

  if (flags.registryDatabase?.trim()) {
    try {
      toPgRegistrySchema(flags.registryDatabase.trim());
    } catch (err) {
      return {
        handled: true,
        ok: false,
        error: redactPostgresError(err).message,
      };
    }
  }

  return { handled: true, ok: true };
}

function safeInitialUrlForPrompt(
  candidate: string | undefined,
  env: NodeJS.ProcessEnv,
  preferAmbientDiscrete = false
): string {
  if (!preferAmbientDiscrete && candidate?.trim()) {
    try {
      return stripPostgresUrlCredentials(candidate.trim());
    } catch {
      /* fall through to discrete/default placeholder */
    }
  }
  try {
    const discrete = buildPostgresUrlFromDiscrete(undefined, env);
    if (discrete) return stripPostgresUrlCredentials(discrete);
  } catch {
    /* ignore malformed PG* env during initial prompt prefill */
  }
  if (candidate?.trim()) {
    try {
      return stripPostgresUrlCredentials(candidate.trim());
    } catch {
      /* fall through to default placeholder */
    }
  }
  return DEFAULT_POSTGRES_PLACEHOLDER_URL;
}

function urlHasEmbeddedPassword(validatedUrl: string): boolean {
  const { url } = parsePostgresWhatwgUrl(validatedUrl);
  if (url.password !== '') return true;
  for (const key of url.searchParams.keys()) {
    if (/^(?:password|passwd|pwd|sslpassword)$/i.test(key)) return true;
  }
  return false;
}

function injectEphemeralPasswordIntoUrl(validatedUrl: string, password: string): string {
  const { url, dummyHost } = parsePostgresWhatwgUrl(validatedUrl);
  // Inject via the `password` query parameter rather than `url.username`/`url.password`
  // so `?user=alice` is never shadowed by a synthesized username and empty-host Unix
  // socket URIs (`postgresql:///db?host=/var/run/postgresql`) never drop userinfo.
  url.searchParams.set('password', password);
  const serialized = url.toString();
  return dummyHost ? serialized.replace('@__cg_no_host__', '@') : serialized;
}

async function promptMaskedPasswordIfNeeded(opts: {
  validatedUrl: string;
  nonInteractive?: boolean;
  prompt: PostgresPrompter;
  env: NodeJS.ProcessEnv;
}): Promise<{ cancelled: true } | { cancelled: false; authUrl: string }> {
  if (
    opts.nonInteractive ||
    typeof opts.prompt.password !== 'function' ||
    urlHasEmbeddedPassword(opts.validatedUrl) ||
    Boolean(opts.env.PGPASSWORD) ||
    Boolean(opts.env.SPANNERCG_POSTGRES_PASSWORD_CMD?.trim())
  ) {
    return { cancelled: false, authUrl: opts.validatedUrl };
  }
  const entered = await opts.prompt.password({
    message: 'PostgreSQL password (masked; leave blank for trust/peer/.pgpass auth)',
  });
  if (typeof entered === 'symbol') {
    return { cancelled: true };
  }
  if (entered.length === 0) {
    return { cancelled: false, authUrl: opts.validatedUrl };
  }
  return {
    cancelled: false,
    authUrl: injectEphemeralPasswordIntoUrl(opts.validatedUrl, entered),
  };
}

function describeExistingNonPgBackend(existing: GlobalSpannerConfig): string {
  return existing.backend === 'omni' ? 'local Spanner Omni' : 'Google Cloud Spanner';
}

const POSTGRES_RUNTIME_AUTH_NOTE =
  'Passwords are never written to config.json. At runtime, authenticate via PGPASSWORD, ' +
  'SPANNERCG_POSTGRES_PASSWORD_CMD (for AWS RDS IAM tokens), or SPANNERCG_POSTGRES_URL.';

export interface PostgresSetupDeps {
  prompt: PostgresPrompter;
  readConfig(): GlobalSpannerConfig;
  writeProfile(profile: SpannerConnectionProfile, opts?: { registryDatabase?: string }): string;
  checkPreflight?(opts: {
    postgresUrl: string;
    registryDatabase: string;
    requireWritePrivilege?: boolean;
  }): Promise<PostgresSetupPreflightResult>;
  bootstrapRegistry?(coords: RegistryConfig): Promise<{ repoCount: number }>;
  installAgents?: () => Promise<void>;
  postgresUrl?: string;
  discreteCoords?: DiscretePostgresCoords;
  registryDatabase?: string;
  reconfigure?: boolean;
  nonInteractive?: boolean;
  env?: NodeJS.ProcessEnv;
}

export type PostgresSetupStatus =
  | 'complete'
  | 'cancelled'
  | 'invalid-url'
  | 'invalid-registry-db'
  | 'unreachable'
  | 'auth-failed'
  | 'unsupported-version'
  | 'insufficient-privilege'
  | 'bootstrap-failed';

export interface PostgresSetupResult {
  status: PostgresSetupStatus;
  config?: GlobalSpannerConfig;
  configPath?: string;
  postgresUrl?: string;
  registrySchema?: string;
  serverVersion?: string;
  repoCount?: number;
  message?: string;
}

/* v8 ignore start */
async function defaultBootstrapPostgresRegistry(
  coords: RegistryConfig
): Promise<{ repoCount: number }> {
  const mod = await import('../registry/registry-store');
  const store = await mod.RegistryStore.openOrCreate(coords);
  try {
    const rows = await store.listRepos();
    return { repoCount: rows.length };
  } finally {
    await store.close().catch(() => undefined);
  }
}

function defaultCheckPreflightFactory(
  env: NodeJS.ProcessEnv,
  defaultWrite: boolean
): (pOpts: {
  postgresUrl: string;
  registryDatabase: string;
  requireWritePrivilege?: boolean;
}) => Promise<PostgresSetupPreflightResult> {
  return (pOpts) =>
    checkPostgresSetupPreflight({
      postgresUrl: pOpts.postgresUrl,
      registryDatabase: pOpts.registryDatabase,
      requireWritePrivilege: pOpts.requireWritePrivilege ?? defaultWrite,
      env,
    });
}
/* v8 ignore stop */

export async function runPostgresSetup(deps: PostgresSetupDeps): Promise<PostgresSetupResult> {
  if (typeof deps.writeProfile !== 'function') {
    throw new Error('PostgresSetupDeps.writeProfile is required');
  }
  const { prompt } = deps;
  const env = deps.env ?? process.env;
  const checkPreflight = deps.checkPreflight ?? defaultCheckPreflightFactory(env, true);
  const bootstrap = deps.bootstrapRegistry ?? defaultBootstrapPostgresRegistry;

  prompt.intro('Configure PostgreSQL 18+ backend (self-hosted or AWS RDS / Aurora)');

  const existing = deps.readConfig();
  const existingIsPostgres = existing.backend === 'postgres' && Boolean(existing.postgresUrl);
  const existingIsOther =
    !existingIsPostgres &&
    Boolean(existing.backend === 'cloud' || existing.backend === 'omni' || existing.instance);

  if (existingIsOther) {
    const otherName = describeExistingNonPgBackend(existing);
    const otherLabel = formatSpannerBackendLabel(existing);
    if (deps.nonInteractive) {
      prompt.info(
        `Switching machine configuration from ${otherName} (${otherLabel}) to PostgreSQL.`
      );
    } else {
      prompt.info(`Currently configured for ${otherName} (${otherLabel}).`);
      const confirmSwitch = await prompt.confirm({
        message: `Switch this machine from ${otherName} to PostgreSQL?`,
        initialValue: true,
      });
      if (typeof confirmSwitch === 'symbol') return { status: 'cancelled' };
      if (confirmSwitch !== true) {
        prompt.info(`Keeping ${otherName} configuration.`);
        return { status: 'complete', config: existing };
      }
    }
  }

  let explicitDiscreteUrl: string | null = null;
  if (deps.discreteCoords) {
    try {
      explicitDiscreteUrl = buildPostgresUrlFromDiscrete(deps.discreteCoords, env);
    } catch (err) {
      const message = redactPostgresError(err).message;
      prompt.error(message);
      return { status: 'invalid-url', message };
    }
  }

  const explicitUrl =
    deps.postgresUrl?.trim() ||
    env.SPANNERCG_POSTGRES_URL?.trim() ||
    explicitDiscreteUrl ||
    undefined;

  let askCoords =
    !deps.nonInteractive &&
    (deps.reconfigure === true || !existingIsPostgres) &&
    explicitUrl === undefined;

  if (
    !deps.nonInteractive &&
    existingIsPostgres &&
    !deps.reconfigure &&
    explicitUrl === undefined
  ) {
    prompt.info(`Already configured: ${formatSpannerBackendLabel(existing)}.`);
    const change = await prompt.confirm({
      message: 'Change these settings?',
      initialValue: false,
    });
    if (typeof change === 'symbol') return { status: 'cancelled' };
    askCoords = change === true;
  }

  let rawUrl =
    explicitUrl ||
    (!deps.reconfigure && existingIsPostgres ? existing.postgresUrl : undefined) ||
    '';
  if (!rawUrl && deps.nonInteractive) {
    try {
      rawUrl = buildPostgresUrlFromDiscrete(undefined, env) ?? '';
    } catch (err) {
      const message = redactPostgresError(err).message;
      prompt.error(message);
      return { status: 'invalid-url', message };
    }
    if (!rawUrl && existingIsPostgres) {
      rawUrl = existing.postgresUrl ?? '';
    }
  }

  let registryDatabase =
    deps.registryDatabase?.trim() ||
    env.SPANNERCG_REGISTRY_DATABASE?.trim() ||
    existing.registryDatabase ||
    REGISTRY_DEFAULT_DATABASE;

  if (askCoords) {
    const initialUrl = safeInitialUrlForPrompt(
      existingIsPostgres ? existing.postgresUrl : rawUrl,
      env,
      Boolean(deps.reconfigure)
    );
    const typedUrl = await prompt.text({
      message: 'PostgreSQL 18+ connection URL',
      initialValue: initialUrl,
      placeholder: 'postgresql://user@host:5432/spannercg?sslmode=require',
    });
    if (typeof typedUrl === 'symbol') return { status: 'cancelled' };
    rawUrl = typedUrl.trim() || initialUrl;

    if (deps.registryDatabase === undefined) {
      const typedDb = await prompt.text({
        message: 'Catalog database / schema slug',
        initialValue: registryDatabase,
        placeholder: REGISTRY_DEFAULT_DATABASE,
      });
      if (typeof typedDb === 'symbol') return { status: 'cancelled' };
      registryDatabase = typedDb.trim() || REGISTRY_DEFAULT_DATABASE;
    }
  }

  if (!rawUrl.trim()) {
    const message =
      'Missing PostgreSQL connection URL: pass --postgres-url <postgresql://user@host:5432/db> or set SPANNERCG_POSTGRES_URL.';
    prompt.error(message);
    return { status: 'invalid-url', message };
  }

  // 1 · Validate URL and strip credentials for persistence before network calls.
  let validatedUrl: string;
  let sanitizedUrl: string;
  try {
    validatedUrl = validatePostgresUrl(rawUrl, SpannerConfigError);
    sanitizedUrl = stripPostgresUrlCredentials(validatedUrl);
  } catch (err) {
    const message = redactPostgresError(err).message;
    prompt.error(message);
    return { status: 'invalid-url', message };
  }

  let registrySchema: string;
  try {
    registrySchema = toPgRegistrySchema(registryDatabase);
  } catch (err) {
    const message = redactPostgresError(err).message;
    prompt.error(message);
    return { status: 'invalid-registry-db', postgresUrl: sanitizedUrl, message };
  }

  const pwPrompt = await promptMaskedPasswordIfNeeded({
    validatedUrl,
    nonInteractive: deps.nonInteractive,
    prompt,
    env,
  });
  if (pwPrompt.cancelled) {
    return { status: 'cancelled' };
  }
  const authUrl = pwPrompt.authUrl;

  const label = formatSpannerBackendLabel({
    backend: 'postgres',
    postgresUrl: sanitizedUrl,
  });

  // 2 · Verify connectivity, PostgreSQL 18+ version, and writer privileges.
  const preflight = await prompt.task(`Checking PostgreSQL 18+ at ${label}…`, () =>
    checkPreflight({
      postgresUrl: authUrl,
      registryDatabase,
      requireWritePrivilege: true,
    })
  );

  if (!preflight.ok) {
    const statusMap: Record<string, PostgresSetupStatus> = {
      'invalid-config': 'invalid-url',
      unreachable: 'unreachable',
      'auth-failed': 'auth-failed',
      'unsupported-version': 'unsupported-version',
      'insufficient-privilege': 'insufficient-privilege',
    };
    const mappedStatus =
      (preflight.failureKind && statusMap[preflight.failureKind]) || 'unreachable';
    const message = redactPostgresUrl(
      preflight.error ?? `PostgreSQL preflight failed on ${label}.`
    );
    prompt.error(message);
    return {
      status: mappedStatus,
      postgresUrl: sanitizedUrl,
      registrySchema,
      serverVersion: preflight.serverVersion,
      message,
    };
  }

  // 3 · Bootstrap shared catalog schema (`RegistryStore.openOrCreate`).
  const coords: RegistryConfig = {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database: registryDatabase,
    postgresUrl: authUrl,
  };
  let repoCount = 0;
  try {
    const res = await prompt.task(
      `Bootstrapping catalog schema "${registrySchema}" ("${registryDatabase}")…`,
      () => bootstrap(coords)
    );
    repoCount = res.repoCount;
  } catch (err) {
    const guidance = classifyPostgresPreflightError(err, coords);
    const message = `Failed to initialize catalog schema "${registrySchema}" on ${label}: ${guidance}`;
    prompt.error(message);
    return {
      status: 'bootstrap-failed',
      postgresUrl: sanitizedUrl,
      registrySchema,
      serverVersion: preflight.serverVersion,
      message,
    };
  }

  // 4 · Persist switch-safe NON-SECRET coordinates (`REQ-SEC-02`).
  const config: GlobalSpannerConfig = {
    backend: 'postgres' as SpannerBackendKind,
    postgresUrl: sanitizedUrl,
    registryDatabase,
  };
  const pgProfile: SpannerConnectionProfile = {
    backend: 'postgres',
    postgresUrl: sanitizedUrl,
    project: 'postgres',
    instance: 'postgres',
  };
  const configPath = deps.writeProfile(pgProfile, { registryDatabase });

  const verSuffix = preflight.serverVersion ? ` (PostgreSQL ${preflight.serverVersion})` : '';
  prompt.info(
    `Connected to ${label}${verSuffix} — catalog "${registryDatabase}" (schema "${registrySchema}") is ready ` +
      `(${repoCount} ${repoCount === 1 ? 'repository' : 'repositories'}).`
  );
  prompt.info(`Saved non-secret coordinates to ${configPath}.`);
  if (prompt.note) {
    prompt.note(POSTGRES_RUNTIME_AUTH_NOTE, 'Credential safety');
  } else {
    prompt.info(`Note: ${POSTGRES_RUNTIME_AUTH_NOTE}`);
  }

  // 5 · Optional coding-agent MCP installation.
  if (deps.installAgents && !deps.nonInteractive) {
    const doInstall = await prompt.confirm({
      message: 'Add the spannercg server to your coding agents now?',
      initialValue: true,
    });
    if (doInstall === true) await deps.installAgents();
  }

  prompt.outro('Ready. Index a repo:  cd <repo> && spannercg index');
  return {
    status: 'complete',
    config,
    configPath,
    postgresUrl: sanitizedUrl,
    registrySchema,
    serverVersion: preflight.serverVersion,
    repoCount,
  };
}

export type PostgresProbeFailureCode =
  | 'UNAUTHENTICATED'
  | 'PERMISSION_DENIED'
  | 'NOT_FOUND'
  | 'UNAVAILABLE'
  | 'UNSUPPORTED_VERSION'
  | 'UNKNOWN';

export type PostgresProbeResult =
  | { ok: true; repoCount: number }
  | { ok: false; code: PostgresProbeFailureCode; message: string };

/**
 * Map a read-only PostgreSQL engineer-attach probe failure to an actionable,
 * credential-redacted remediation message.
 */
export function postgresProbeRemedy(
  failure: Extract<PostgresProbeResult, { ok: false }>,
  coords: RegistryConfig
): string {
  const label = formatSpannerBackendLabel(coords);
  let registrySchema = 'codegraph_registry';
  try {
    registrySchema = toPgRegistrySchema(coords.database ?? REGISTRY_DEFAULT_DATABASE);
  } catch {
    /* keep default schema label */
  }
  const cleanMsg = redactPostgresUrl(failure.message);

  switch (failure.code) {
    case 'UNAUTHENTICATED':
      return /PostgreSQL authentication failed|rejected unencrypted connection|dynamic password command failed/i.test(
        cleanMsg
      )
        ? cleanMsg
        : `PostgreSQL authentication failed on ${label} (${cleanMsg}). ` +
            'Verify PGPASSWORD, SPANNERCG_POSTGRES_PASSWORD_CMD (AWS RDS IAM token), or SPANNERCG_POSTGRES_URL, and check sslmode / PGSSLROOTCERT.';
    case 'PERMISSION_DENIED':
      return (
        `Your PostgreSQL role cannot read catalog schema "${registrySchema}" on ${label} (${cleanMsg}). ` +
        'Ask a platform administrator to grant least-privilege read access:\n' +
        `  GRANT USAGE ON SCHEMA "${registrySchema}" TO <reader_role>;\n` +
        `  GRANT SELECT ON ALL TABLES IN SCHEMA "${registrySchema}" TO <reader_role>;`
      );
    case 'NOT_FOUND':
      return (
        `Catalog schema "${registrySchema}" ("${coords.database ?? REGISTRY_DEFAULT_DATABASE}") does not exist on ${label} yet. ` +
        'Ask a platform writer to run `spannercg setup --backend postgres` (or `spannercg index`) first, or verify `--registry-db`.'
      );
    case 'UNSUPPORTED_VERSION':
      return cleanMsg;
    case 'UNAVAILABLE':
      return (
        `Could not reach PostgreSQL (${label}): ${cleanMsg}. ` +
        'Check network/VPN connectivity, security groups, and TLS settings (sslmode / PGSSLROOTCERT).'
      );
    default:
      return `PostgreSQL check failed on ${label}: ${cleanMsg}`;
  }
}

export interface ProbeRegistryStoreLike {
  listRepos(): Promise<RegistryRepoRow[]>;
  close(): Promise<void>;
}

/**
 * Read-only probe for `spannercg connect --backend postgres`: opens
 * `RegistryStore.open(coords)` (zero DDL, zero `CREATE` privileges required!)
 * and runs one bounded `listRepos()` read.
 */
export async function probePostgresRegistry(
  coords: RegistryConfig,
  timeoutMs = 10_000,
  openStore?: (coords: RegistryConfig) => Promise<ProbeRegistryStoreLike> | ProbeRegistryStoreLike
): Promise<PostgresProbeResult> {
  let store: ProbeRegistryStoreLike | null = null;
  try {
    if (openStore) {
      store = await openStore(coords);
    } else {
      const mod = await import('../registry/registry-store');
      store = mod.RegistryStore.open(coords);
    }
    const rows = await new Promise<RegistryRepoRow[]>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(Object.assign(new Error('timed out'), { code: 14 })),
        timeoutMs
      );
      store!.listRepos().then(
        (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        (e: unknown) => {
          clearTimeout(timer);
          reject(e);
        }
      );
    });
    return { ok: true, repoCount: rows.length };
  } catch (err) {
    const authHint = postgresAuthErrorHint(err, { knownPostgresContext: true });
    const redacted = redactPostgresError(err);
    const code =
      (err as { grpcCode?: number; code?: number })?.grpcCode ??
      (err as { code?: number })?.code;
    const named: PostgresProbeFailureCode =
      code === 16 ||
      (authHint !== null && !/Insufficient PostgreSQL privileges/i.test(authHint))
        ? 'UNAUTHENTICATED'
        : code === 7 || /permission denied|insufficient PostgreSQL privileges/i.test(redacted.message)
          ? 'PERMISSION_DENIED'
          : code === 5 || /does not exist|not found/i.test(redacted.message)
            ? 'NOT_FOUND'
            : code === 14 ||
                code === 4 ||
                /ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|ETIMEDOUT|EAI_AGAIN|timed out/i.test(
                  redacted.message
                )
              ? 'UNAVAILABLE'
              : 'UNKNOWN';
    return {
      ok: false,
      code: named,
      message: named === 'UNAUTHENTICATED' && authHint ? authHint : redacted.message,
    };
  } finally {
    await store?.close().catch(() => undefined);
  }
}

export interface PostgresConnectDeps {
  prompt: PostgresPrompter;
  readConfig(): GlobalSpannerConfig;
  writeProfile(profile: SpannerConnectionProfile, opts?: { registryDatabase?: string }): string;
  checkPreflight?(opts: {
    postgresUrl: string;
    registryDatabase: string;
    requireWritePrivilege?: boolean;
  }): Promise<PostgresSetupPreflightResult>;
  probe?(coords: RegistryConfig): Promise<PostgresProbeResult>;
  installAgents?: () => Promise<void>;
  postgresUrl?: string;
  discreteCoords?: DiscretePostgresCoords;
  registryDatabase?: string;
  reconfigure?: boolean;
  nonInteractive?: boolean;
  env?: NodeJS.ProcessEnv;
}

export type PostgresConnectStatus =
  | 'complete'
  | 'cancelled'
  | 'invalid-url'
  | 'invalid-registry-db'
  | 'probe-failed';

export interface PostgresConnectResult {
  status: PostgresConnectStatus;
  config?: GlobalSpannerConfig;
  configPath?: string;
  postgresUrl?: string;
  registrySchema?: string;
  repoCount?: number;
  code?: PostgresProbeFailureCode;
  message?: string;
}

/**
 * Read-only engineer attach flow (`spannercg connect --backend postgres`).
 * Requires ONLY `CONNECT` on database, `USAGE` on catalog schema, and `SELECT`
 * on catalog tables — provisions nothing and executes zero DDL or `gcloud` calls.
 */
export async function runPostgresConnect(
  deps: PostgresConnectDeps
): Promise<PostgresConnectResult> {
  if (typeof deps.writeProfile !== 'function') {
    throw new Error('PostgresConnectDeps.writeProfile is required');
  }
  const { prompt } = deps;
  const env = deps.env ?? process.env;
  const probe = deps.probe ?? probePostgresRegistry;
  const checkPreflight =
    deps.checkPreflight ?? (deps.probe ? undefined : defaultCheckPreflightFactory(env, false));

  prompt.intro('Connect this machine to your team’s shared PostgreSQL codebase knowledge');

  const existing = deps.readConfig();
  const existingIsPostgres = existing.backend === 'postgres' && Boolean(existing.postgresUrl);
  const existingIsOther =
    !existingIsPostgres &&
    Boolean(existing.backend === 'cloud' || existing.backend === 'omni' || existing.instance);

  if (existingIsOther) {
    const otherName = describeExistingNonPgBackend(existing);
    const otherLabel = formatSpannerBackendLabel(existing);
    if (deps.nonInteractive) {
      prompt.info(
        `Switching machine configuration from ${otherName} (${otherLabel}) to PostgreSQL.`
      );
    } else {
      prompt.info(`Currently configured for ${otherName} (${otherLabel}).`);
      const switchToPg = await prompt.confirm({
        message: `Switch this machine from ${otherName} to shared PostgreSQL?`,
        initialValue: false,
      });
      if (typeof switchToPg === 'symbol') return { status: 'cancelled' };
      if (switchToPg !== true) {
        prompt.info(`Keeping ${otherName} configuration.`);
        return { status: 'complete', config: existing };
      }
    }
  }

  let explicitDiscreteUrl: string | null = null;
  if (deps.discreteCoords) {
    try {
      explicitDiscreteUrl = buildPostgresUrlFromDiscrete(deps.discreteCoords, env);
    } catch (err) {
      const message = redactPostgresError(err).message;
      prompt.error(message);
      return { status: 'invalid-url', message };
    }
  }

  const explicitUrl =
    deps.postgresUrl?.trim() ||
    env.SPANNERCG_POSTGRES_URL?.trim() ||
    explicitDiscreteUrl ||
    undefined;

  let askCoords =
    !deps.nonInteractive &&
    (deps.reconfigure === true || !existingIsPostgres) &&
    explicitUrl === undefined;

  if (
    !deps.nonInteractive &&
    existingIsPostgres &&
    !deps.reconfigure &&
    explicitUrl === undefined
  ) {
    prompt.info(`Already configured: ${formatSpannerBackendLabel(existing)}.`);
    const re = await prompt.confirm({ message: 'Change these settings?', initialValue: false });
    if (typeof re === 'symbol') return { status: 'cancelled' };
    askCoords = re === true;
  }

  let rawUrl =
    explicitUrl ||
    (!deps.reconfigure && existingIsPostgres ? existing.postgresUrl : undefined) ||
    '';
  if (!rawUrl && deps.nonInteractive) {
    try {
      rawUrl = buildPostgresUrlFromDiscrete(undefined, env) ?? '';
    } catch (err) {
      const message = redactPostgresError(err).message;
      prompt.error(message);
      return { status: 'invalid-url', message };
    }
    if (!rawUrl && existingIsPostgres) {
      rawUrl = existing.postgresUrl ?? '';
    }
  }

  let registryDatabase =
    deps.registryDatabase?.trim() ||
    env.SPANNERCG_REGISTRY_DATABASE?.trim() ||
    existing.registryDatabase ||
    REGISTRY_DEFAULT_DATABASE;

  if (askCoords) {
    const initialUrl = safeInitialUrlForPrompt(
      existingIsPostgres ? existing.postgresUrl : rawUrl,
      env,
      Boolean(deps.reconfigure)
    );
    const typedUrl = await prompt.text({
      message: 'PostgreSQL 18+ connection URL',
      initialValue: initialUrl,
      placeholder: 'postgresql://reader@host:5432/spannercg?sslmode=require',
    });
    if (typeof typedUrl === 'symbol') return { status: 'cancelled' };
    rawUrl = typedUrl.trim() || initialUrl;

    if (deps.registryDatabase === undefined) {
      const typedDb = await prompt.text({
        message: 'Catalog database / schema slug',
        initialValue: registryDatabase,
        placeholder: REGISTRY_DEFAULT_DATABASE,
      });
      if (typeof typedDb === 'symbol') return { status: 'cancelled' };
      registryDatabase = typedDb.trim() || REGISTRY_DEFAULT_DATABASE;
    }
  }

  if (!rawUrl.trim()) {
    const message =
      'Missing PostgreSQL connection URL: pass --postgres-url <postgresql://reader@host:5432/db> or set SPANNERCG_POSTGRES_URL.';
    prompt.error(message);
    return { status: 'invalid-url', message };
  }

  let validatedUrl: string;
  let sanitizedUrl: string;
  try {
    validatedUrl = validatePostgresUrl(rawUrl, SpannerConfigError);
    sanitizedUrl = stripPostgresUrlCredentials(validatedUrl);
  } catch (err) {
    const message = redactPostgresError(err).message;
    prompt.error(message);
    return { status: 'invalid-url', message };
  }

  let registrySchema: string;
  try {
    registrySchema = toPgRegistrySchema(registryDatabase);
  } catch (err) {
    const message = redactPostgresError(err).message;
    prompt.error(message);
    return { status: 'invalid-registry-db', postgresUrl: sanitizedUrl, message };
  }

  const pwPrompt = await promptMaskedPasswordIfNeeded({
    validatedUrl,
    nonInteractive: deps.nonInteractive,
    prompt,
    env,
  });
  if (pwPrompt.cancelled) {
    return { status: 'cancelled' };
  }
  const authUrl = pwPrompt.authUrl;

  const coords: RegistryConfig = {
    backend: 'postgres',
    gcpProjectId: 'postgres',
    instance: 'postgres',
    database: registryDatabase,
    postgresUrl: authUrl,
  };
  const label = formatSpannerBackendLabel({
    backend: 'postgres',
    postgresUrl: sanitizedUrl,
  });

  if (checkPreflight) {
    const pre = await prompt.task(`Checking PostgreSQL 18+ read access at ${label}…`, () =>
      checkPreflight({
        postgresUrl: authUrl,
        registryDatabase,
        requireWritePrivilege: false,
      })
    );
    if (!pre.ok) {
      const mappedCode: PostgresProbeFailureCode =
        pre.failureKind === 'auth-failed'
          ? 'UNAUTHENTICATED'
          : pre.failureKind === 'insufficient-privilege'
            ? 'PERMISSION_DENIED'
            : pre.failureKind === 'registry-not-found'
              ? 'NOT_FOUND'
              : pre.failureKind === 'unsupported-version'
                ? 'UNSUPPORTED_VERSION'
                : 'UNAVAILABLE';
      const message =
        mappedCode === 'UNSUPPORTED_VERSION' ||
        mappedCode === 'NOT_FOUND' ||
        mappedCode === 'PERMISSION_DENIED' ||
        mappedCode === 'UNAUTHENTICATED'
          ? redactPostgresUrl(pre.error ?? '')
          : postgresProbeRemedy(
              { ok: false, code: mappedCode, message: pre.error ?? 'unreachable' },
              coords
            );
      prompt.error(message);
      return {
        status: 'probe-failed',
        postgresUrl: sanitizedUrl,
        registrySchema,
        code: mappedCode,
        message,
      };
    }
  }

  const probeRes = await prompt.task('Checking access to the remote codebase knowledge…', () =>
    probe(coords)
  );
  if (!probeRes.ok) {
    const remedy = postgresProbeRemedy(probeRes, coords);
    prompt.error(remedy);
    return {
      status: 'probe-failed',
      postgresUrl: sanitizedUrl,
      registrySchema,
      code: probeRes.code,
      message: remedy,
    };
  }

  const config: GlobalSpannerConfig = {
    backend: 'postgres',
    postgresUrl: sanitizedUrl,
    registryDatabase,
  };
  const pgProfile: SpannerConnectionProfile = {
    backend: 'postgres',
    postgresUrl: sanitizedUrl,
    project: 'postgres',
    instance: 'postgres',
  };
  const configPath = deps.writeProfile(pgProfile, { registryDatabase });

  prompt.info(
    `Connected — ${probeRes.repoCount} ${probeRes.repoCount === 1 ? 'repository is' : 'repositories are'} ` +
      `served from ${formatSpannerBackendLabel(config)}.`
  );
  prompt.info(
    `Saved non-secret coordinates to ${configPath}. Repos that commit a "repoId" now attach automatically.`
  );
  if (prompt.note) {
    prompt.note(POSTGRES_RUNTIME_AUTH_NOTE, 'Credential safety');
  } else {
    prompt.info(`Note: ${POSTGRES_RUNTIME_AUTH_NOTE}`);
  }

  if (deps.installAgents && !deps.nonInteractive) {
    const doInstall = await prompt.confirm({
      message: 'Add the spannercg server to your coding agents now?',
      initialValue: true,
    });
    if (doInstall === true) await deps.installAgents();
  }

  prompt.outro('Done — open any onboarded repo in your agent and just ask.');
  return {
    status: 'complete',
    config,
    configPath,
    postgresUrl: sanitizedUrl,
    registrySchema,
    repoCount: probeRes.repoCount,
  };
}

export type ClackImporter = (specifier: string) => Promise<typeof import('@clack/prompts')>;

/* v8 ignore start */
type ClackWithPassword = typeof import('@clack/prompts') & {
  password(opts: { message: string }): Promise<string | symbol | undefined>;
};

function buildClackPrompter(rawClack: typeof import('@clack/prompts')): PostgresPrompter {
  const clack = rawClack as ClackWithPassword;
  return {
    intro: (m: string) => clack.intro(m),
    outro: (m: string) => clack.outro(m),
    note: (m: string, title?: string) => clack.note(m, title),
    info: (m: string) => clack.log.info(m),
    error: (m: string) => clack.log.error(m),
    text: async (tOpts) => {
      const v = await clack.text(tOpts);
      return clack.isCancel(v) ? POSTGRES_CANCEL : (v as string);
    },
    password: async (pOpts) => {
      const v = await clack.password(pOpts);
      return clack.isCancel(v) ? POSTGRES_CANCEL : (v ?? '');
    },
    confirm: async (cOpts) => {
      const v = await clack.confirm(cOpts);
      return clack.isCancel(v) ? POSTGRES_CANCEL : (v as boolean);
    },
    task: async <T>(start: string, work: () => Promise<T>): Promise<T> => {
      const s = clack.spinner();
      s.start(start);
      try {
        return await work();
      } finally {
        s.stop();
      }
    },
  };
}

function defaultWriteStderr(s: string): void {
  process.stderr.write(s);
}

function defaultSetExitCode(code: number): void {
  process.exitCode = code;
}

async function defaultConfigCallbacks(env: NodeJS.ProcessEnv): Promise<{
  readConfig(): GlobalSpannerConfig;
  writeProfile(profile: SpannerConnectionProfile, opts?: { registryDatabase?: string }): string;
}> {
  const mod = await import('./global-config');
  return {
    readConfig: () => mod.readGlobalConfig(env),
    writeProfile: (profile, pOpts) => mod.writeConnectionProfile(profile, pOpts, env),
  };
}

async function defaultInstallAgents(): Promise<void> {
  const { runInstaller } = await import('../installer');
  await runInstaller();
}
/* v8 ignore stop */

export interface PostgresCliAdapterIo {
  env?: NodeJS.ProcessEnv;
  stdinIsTTY?: boolean;
  readConfig?(): GlobalSpannerConfig;
  writeProfile?(profile: SpannerConnectionProfile, opts?: { registryDatabase?: string }): string;
  prompt?: PostgresPrompter;
  installAgents?(): Promise<void>;
  writeStderr?(text: string): void;
  setExitCode?(code: number): void;
  runSetupImpl?: typeof runPostgresSetup;
  runConnectImpl?: typeof runPostgresConnect;
}

/**
 * Determine whether `spannercg setup` should run non-interactively for PostgreSQL.
 * Ambient discrete `PG*` env vars (such as `PGHOST`) never force `nonInteractive`
 * on a TTY; only an explicit `--postgres-url` / `SPANNERCG_POSTGRES_URL` or a
 * non-TTY stdin forces non-interactive execution.
 */
export function resolvePostgresSetupNonInteractive(
  opts: { postgresUrl?: string },
  env: NodeJS.ProcessEnv,
  stdinIsTTY: boolean,
  fromInteractivePicker = false
): boolean {
  if (fromInteractivePicker) {
    return !stdinIsTTY;
  }
  const hasExplicitUrl = Boolean(
    opts.postgresUrl?.trim() || env.SPANNERCG_POSTGRES_URL?.trim()
  );
  return Boolean(hasExplicitUrl || !stdinIsTTY);
}

/**
 * Determine whether `spannercg connect` should run non-interactively for PostgreSQL.
 * Ambient discrete `PG*` env vars never force `nonInteractive` on a TTY.
 */
export function resolvePostgresConnectNonInteractive(
  opts: { postgresUrl?: string; nonInteractive?: boolean },
  env: NodeJS.ProcessEnv,
  stdinIsTTY: boolean
): boolean {
  const hasExplicitUrl = Boolean(
    opts.postgresUrl?.trim() || env.SPANNERCG_POSTGRES_URL?.trim()
  );
  return Boolean(opts.nonInteractive || hasExplicitUrl || !stdinIsTTY);
}

/**
 * CLI adapter called from `src/bin/codegraph.ts` (`spannercg setup`) so all
 * PostgreSQL flag validation, prompting, preflight, and persistence stay out of
 * the upstream CLI touchpoint. Returns `true` when handled (or failed with
 * `exitCode = 1`), or `false` when Cloud / Omni setup should proceed.
 */
export async function tryHandlePostgresSetupCli(
  opts: {
    reconfigure?: boolean;
    backend?: string;
    postgresUrl?: string;
    project?: string;
    instance?: string;
    registryDb?: string;
    provision?: boolean;
    hasOmniTarget?: boolean;
  },
  importESM: ClackImporter,
  fromInteractivePicker = false,
  io?: PostgresCliAdapterIo
): Promise<boolean> {
  const env = io?.env ?? process.env;
  const stdinIsTTY = io?.stdinIsTTY ?? Boolean(process.stdin.isTTY);
  const writeStderr = io?.writeStderr ?? defaultWriteStderr;
  const setExitCode = io?.setExitCode ?? defaultSetExitCode;
  const cfgCbs =
    io?.readConfig && io?.writeProfile
      ? { readConfig: io.readConfig, writeProfile: io.writeProfile }
      : await defaultConfigCallbacks(env);

  const existing = cfgCbs.readConfig();
  const validated = validatePostgresSetupFlags(opts, env, existing);
  if (!validated.handled) return false;
  if (!validated.ok) {
    writeStderr(`✗ ${validated.error}\n`);
    setExitCode(1);
    return true;
  }

  const prompt = io?.prompt ?? buildClackPrompter(await importESM('@clack/prompts'));
  const nonInteractive = resolvePostgresSetupNonInteractive(
    opts,
    env,
    stdinIsTTY,
    fromInteractivePicker
  );
  const runImpl = io?.runSetupImpl ?? runPostgresSetup;

  const result = await runImpl({
    prompt,
    readConfig: cfgCbs.readConfig,
    writeProfile: cfgCbs.writeProfile,
    installAgents: io?.installAgents ?? defaultInstallAgents,
    postgresUrl: opts.postgresUrl,
    registryDatabase: opts.registryDb,
    reconfigure: opts.reconfigure,
    nonInteractive,
    env,
  });
  if (result.status !== 'complete' && result.status !== 'cancelled') {
    setExitCode(1);
  }
  return true;
}

/**
 * CLI adapter called from `src/bin/codegraph.ts` (`spannercg connect`).
 * Returns `true` when handled (or failed with `exitCode = 1`), or
 * `false` when Cloud Spanner engineer setup should proceed.
 */
export async function tryHandlePostgresConnectCli(
  opts: {
    reconfigure?: boolean;
    backend?: string;
    postgresUrl?: string;
    project?: string;
    instance?: string;
    registryDatabase?: string;
    nonInteractive?: boolean;
  },
  importESM: ClackImporter,
  io?: PostgresCliAdapterIo
): Promise<boolean> {
  const env = io?.env ?? process.env;
  const stdinIsTTY = io?.stdinIsTTY ?? Boolean(process.stdin.isTTY);
  const writeStderr = io?.writeStderr ?? defaultWriteStderr;
  const setExitCode = io?.setExitCode ?? defaultSetExitCode;
  const cfgCbs =
    io?.readConfig && io?.writeProfile
      ? { readConfig: io.readConfig, writeProfile: io.writeProfile }
      : await defaultConfigCallbacks(env);

  const existing = cfgCbs.readConfig();
  const validated = validatePostgresConnectFlags(opts, env, existing);
  if (!validated.handled) return false;
  if (!validated.ok) {
    writeStderr(`✗ ${validated.error}\n`);
    setExitCode(1);
    return true;
  }

  const prompt = io?.prompt ?? buildClackPrompter(await importESM('@clack/prompts'));
  const nonInteractive = resolvePostgresConnectNonInteractive(opts, env, stdinIsTTY);
  const runImpl = io?.runConnectImpl ?? runPostgresConnect;

  const result = await runImpl({
    prompt,
    readConfig: cfgCbs.readConfig,
    writeProfile: cfgCbs.writeProfile,
    installAgents: io?.installAgents ?? defaultInstallAgents,
    postgresUrl: opts.postgresUrl,
    registryDatabase: opts.registryDatabase,
    reconfigure: opts.reconfigure,
    nonInteractive,
    env,
  });
  if (result.status !== 'complete' && result.status !== 'cancelled') {
    setExitCode(1);
  }
  return true;
}

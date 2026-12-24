/**
 * PostgreSQL Identifier Guards, UTF-8 / NUL Sanitization, Secret Redaction,
 * DDL Template Rendering, and Connection-Profile Helpers (`REQ-SEC-01`, `REQ-SEC-02`).
 *
 * Pure built-in Node/TS module (zero `pg` driver import) so config and profile
 * layers can validate and sanitize PostgreSQL coordinates without pulling in
 * socket drivers.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

export const DEFAULT_PG_REGISTRY_SCHEMA = 'codegraph_registry';

/**
 * Strict allowlist for SpannerCG-managed PostgreSQL schema names:
 *  - Per-repo graph schemas: `cg-<slug>` (`1..60` lowercase alphanumeric / hyphen chars)
 *  - Shared registry schema: `codegraph_registry` (or `codegraph-registry`)
 * Explicitly excludes `public`, `pg_catalog`, `pg_*`, and `information_schema`
 * so `DROP SCHEMA ... CASCADE` can never target system or non-SpannerCG schemas.
 */
export const PG_SCHEMA_ALLOWLIST_RE = /^(?:cg-[a-z0-9-]{1,60}|codegraph[_-]registry)$/;

const PG_SAFE_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const PG_RAW_REGISTRY_SLUG_RE = /^[a-z][a-z0-9_-]{0,62}$/;
const RESERVED_PG_SCHEMAS = new Set(['public', 'information_schema']);

export const ALLOWED_PG_SSL_MODES = new Set([
  'disable',
  'allow',
  'prefer',
  'require',
  'no-verify',
  'verify-ca',
  'verify-full',
]);

export type PgSslMode =
  | 'disable'
  | 'allow'
  | 'prefer'
  | 'require'
  | 'no-verify'
  | 'verify-ca'
  | 'verify-full';

export interface PostgresConnectionProfile {
  readonly backend: 'postgres';
  readonly postgresUrl: string;
  readonly project: 'postgres';
  readonly instance: 'postgres';
}

export interface ResolvedPostgresProfile {
  readonly profile: PostgresConnectionProfile;
  readonly source: 'env' | 'file';
  readonly registryDatabase?: string;
}

type ErrorConstructorLike = new (message: string) => Error;

/**
 * Validate `schemaName` against {@link PG_SCHEMA_ALLOWLIST_RE} and return a
 * double-quoted PostgreSQL schema identifier (e.g. `'"cg-acme-payments"'`).
 *
 * Callers interpolate the return value directly before `.table_name`:
 *   `const quotedSchema = quotePgSchema(schemaName);`
 *   `await pool.query(\`SELECT * FROM \${quotedSchema}.nodes WHERE id = $1\`, [id]);`
 */
export function quotePgSchema(schemaName: string): string {
  if (typeof schemaName !== 'string' || !PG_SCHEMA_ALLOWLIST_RE.test(schemaName)) {
    throw new Error(
      `Invalid PostgreSQL schema identifier "${String(schemaName)}": expected "codegraph_registry" or "cg-<lowercase-alnum-hyphen>".`
    );
  }
  return `"${schemaName}"`;
}

/**
 * Validate a controlled lowercase PostgreSQL table/column identifier and return
 * it wrapped in double quotes. Rejects `pg_*` system catalog prefixes.
 */
export function quotePgIdent(ident: string): string {
  if (
    typeof ident !== 'string' ||
    !PG_SAFE_IDENT_RE.test(ident) ||
    ident.startsWith('pg_') ||
    RESERVED_PG_SCHEMAS.has(ident)
  ) {
    throw new Error(`Invalid PostgreSQL identifier "${String(ident)}".`);
  }
  return `"${ident}"`;
}

/**
 * Map a logical SpannerCG `registryDatabase` name (`'codegraph-registry'` by
 * default, or a custom `--registry-db` / test slug) to a validated unquoted
 * PostgreSQL schema name accepted by {@link quotePgSchema}.
 */
export function toPgRegistrySchema(registryDatabase?: string | null): string {
  const trimmed = registryDatabase?.trim();
  if (!trimmed) return DEFAULT_PG_REGISTRY_SCHEMA;

  if (
    !PG_RAW_REGISTRY_SLUG_RE.test(trimmed) ||
    RESERVED_PG_SCHEMAS.has(trimmed) ||
    trimmed.startsWith('pg_') ||
    trimmed.startsWith('pg-')
  ) {
    throw new Error(
      `Invalid PostgreSQL registry schema slug "${trimmed}": must match /^[a-z][a-z0-9_-]{0,62}$/ and cannot target system schemas.`
    );
  }

  if (trimmed === 'codegraph-registry' || trimmed === 'codegraph_registry') {
    return DEFAULT_PG_REGISTRY_SCHEMA;
  }

  if (/^cg-[a-z0-9-]{1,60}$/.test(trimmed)) {
    return trimmed;
  }

  const folded = trimmed.replace(/_/g, '-').replace(/-+/g, '-').replace(/^-+|-+$/g, '');
  const candidate = `cg-reg-${folded}`.slice(0, 63).replace(/-+$/, '');
  if (!PG_SCHEMA_ALLOWLIST_RE.test(candidate)) {
    throw new Error(`Invalid PostgreSQL registry schema slug "${trimmed}".`);
  }
  return candidate;
}

/**
 * Strip embedded `\u0000` NUL bytes rejected by PostgreSQL UTF-8 `TEXT` columns
 * (`SQLSTATE 22021`). Uses a fast `.includes('\0')` check to avoid allocations
 * on clean strings.
 */
export function stripNullBytes(s: string): string {
  return s.includes('\0') ? s.replace(/\0/g, '') : s;
}

/**
 * Nullable convenience wrapper around {@link stripNullBytes}.
 */
export function stripNullBytesNullable(s: string | null | undefined): string | null {
  if (s == null) return null;
  return stripNullBytes(s);
}

/**
 * Deterministically clamp `s` (after stripping NUL bytes) to at most `maxBytes`
 * UTF-8 bytes without splitting multi-byte UTF-8 codepoints or leaving a
 * trailing lone UTF-16 high surrogate (`0xD800..0xDBFF`).
 */
export function clampIndexedString(s: string, maxBytes = 2000): string {
  const clean = stripNullBytes(s);
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(clean, 'utf8') <= maxBytes) return clean;

  let out = clean.slice(0, maxBytes);
  while (Buffer.byteLength(out, 'utf8') > maxBytes) {
    const over = Buffer.byteLength(out, 'utf8') - maxBytes;
    out = out.slice(0, -Math.max(1, Math.ceil(over / 4)));
  }
  if (out.length > 0) {
    const last = out.charCodeAt(out.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) {
      out = out.slice(0, -1);
    }
  }
  return out;
}

/**
 * Scrub passwords and secret tokens from PostgreSQL URLs, query parameters,
 * and libpq key-value connection strings embedded anywhere inside `input`.
 *
 * Examples:
 *  - `postgresql://user:secret@host:5432/db` -> `postgresql://user:***@host:5432/db`
 *  - `postgresql://:secret@host/db` -> `postgresql://:***@host/db`
 *  - `postgresql://user@host/db?password=secret` -> `postgresql://user@host/db?password=***`
 *  - `host=db user=app password='my secret'` -> `host=db user=app password=***`
 */
export function redactPostgresUrl(input: string): string {
  if (!input) return input;

  // 1. Scrub URI userinfo passwords (`postgres[ql]://user:secret@host`)
  let out = input.replace(
    /\b(postgres(?:ql)?:\/\/)([^/\s?#]+)@/gi,
    (full, scheme: string, userinfo: string) => {
      const colonIdx = userinfo.indexOf(':');
      if (colonIdx === -1) return full;
      const userPart = userinfo.slice(0, colonIdx);
      return `${scheme}${userPart}:***@`;
    }
  );

  // 2. Scrub URI query parameters (`?password=...`, `&passwd=...`, `&pwd=...`)
  out = out.replace(/([?&](?:password|passwd|pwd)=)([^&#\s]*)/gi, '$1***');

  // 3. Scrub libpq / DSN key=value tokens (`password='...'`, `password="..."`, `password=...`)
  out = out.replace(
    /(\b(?:password|passwd|pwd)\s*=\s*)(?:'(?:\\.|[^'])*'|"(?:\\.|[^"])*"|[^\s&;'"]+)/gi,
    '$1***'
  );

  return out;
}

const PRESERVED_PG_ERROR_PROPS = [
  'code',
  'severity',
  'detail',
  'hint',
  'constraint',
  'table',
  'schema',
  'column',
  'dataType',
  'routine',
  'errno',
  'syscall',
  'address',
  'port',
] as const;

/**
 * Return an `Error` instance with all PostgreSQL credentials/URLs scrubbed from
 * `message`, `stack`, `detail`, `hint`, and nested `cause`, while preserving
 * SQLSTATE `.code` and diagnostic metadata.
 */
export function redactPostgresError(err: unknown): Error {
  if (err instanceof Error) {
    const cleanMsg = redactPostgresUrl(err.message);
    const wrapped = new Error(cleanMsg);
    wrapped.name = err.name || 'Error';
    if (typeof err.stack === 'string') {
      wrapped.stack = redactPostgresUrl(err.stack);
    }
    const src = err as unknown as Record<string, unknown>;
    const dst = wrapped as unknown as Record<string, unknown>;
    for (const key of PRESERVED_PG_ERROR_PROPS) {
      const val = src[key];
      if (val !== undefined) {
        dst[key] = typeof val === 'string' && (key === 'detail' || key === 'hint')
          ? redactPostgresUrl(val)
          : val;
      }
    }
    if ('cause' in src && src.cause !== undefined) {
      dst.cause = redactPostgresError(src.cause);
    }
    return wrapped;
  }

  const rawMsg =
    typeof err === 'string'
      ? err
      : err && typeof err === 'object' && typeof (err as { message?: unknown }).message === 'string'
        ? (err as { message: string }).message
        : String(err);
  const wrapped = new Error(redactPostgresUrl(rawMsg));
  if (err && typeof err === 'object' && 'code' in err) {
    (wrapped as { code?: unknown }).code = (err as { code?: unknown }).code;
  }
  return wrapped;
}

const DUMMY_UNIX_HOST = '__cg_no_host__';

/**
 * Parse a `postgres://` / `postgresql://` URI with WHATWG `URL`, supporting
 * libpq empty-host Unix socket URIs with userinfo (`postgresql://user@/db?host=/var/run/postgresql`).
 */
export function parsePostgresWhatwgUrl(trimmed: string): { url: URL; dummyHost: boolean } {
  try {
    return { url: new URL(trimmed), dummyHost: false };
  } catch {
    const withDummy = trimmed.replace(
      /^(postgres(?:ql)?:\/\/[^/?#]*?)@(?=[/?#]|$)/i,
      `$1@${DUMMY_UNIX_HOST}`
    );
    if (withDummy !== trimmed) {
      return { url: new URL(withDummy), dummyHost: true };
    }
    throw new Error('Malformed PostgreSQL URI');
  }
}

/**
 * Validate a `postgres://` or `postgresql://` connection URL and return the
 * trimmed URL. Throws `ErrorCtor` with a credential-redacted message on
 * malformed inputs.
 */
export function validatePostgresUrl(
  raw: string,
  ErrorCtor: ErrorConstructorLike = Error
): string {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new ErrorCtor(
      'PostgreSQL connection URL cannot be empty (expected postgresql://user@host:5432/database).'
    );
  }
  const trimmed = raw.trim();
  if (!/^postgres(?:ql)?:\/\//i.test(trimmed)) {
    throw new ErrorCtor(
      `Invalid PostgreSQL URL "${redactPostgresUrl(trimmed)}": expected "postgresql://" or "postgres://" scheme.`
    );
  }

  let parsed: URL;
  let dummyHost = false;
  try {
    ({ url: parsed, dummyHost } = parsePostgresWhatwgUrl(trimmed));
  } catch {
    throw new ErrorCtor(
      `Malformed PostgreSQL URL "${redactPostgresUrl(trimmed)}": could not parse URI.`
    );
  }

  const queryHost = parsed.searchParams.get('host')?.trim();
  const host = dummyHost ? '' : parsed.hostname.replace(/^\[(.+)\]$/, '$1').trim();
  if (!host && !queryHost) {
    throw new ErrorCtor(
      `Invalid PostgreSQL URL "${redactPostgresUrl(trimmed)}": missing hostname.`
    );
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!/^\d+$/.test(parsed.port) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new ErrorCtor(
        `Invalid port "${parsed.port}" in PostgreSQL URL "${redactPostgresUrl(trimmed)}": port must be between 1 and 65535.`
      );
    }
  }

  const sslMode = parsed.searchParams.get('sslmode')?.trim().toLowerCase();
  if (sslMode && !ALLOWED_PG_SSL_MODES.has(sslMode)) {
    throw new ErrorCtor(
      `Unsupported sslmode "${sslMode}" in PostgreSQL URL "${redactPostgresUrl(trimmed)}": expected one of ${[...ALLOWED_PG_SSL_MODES].join(', ')}.`
    );
  }

  return trimmed;
}

/**
 * Strip embedded userinfo passwords and `password`/`passwd`/`pwd` query
 * parameters from a PostgreSQL URL so `~/.config/spannercg/config.json` stores
 * non-secret connection coordinates only (`REQ-SEC-02`).
 */
export function stripPostgresUrlCredentials(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return trimmed;
  try {
    if (!/^postgres(?:ql)?:\/\//i.test(trimmed)) {
      return redactPostgresUrl(trimmed);
    }
    const { url: parsed, dummyHost } = parsePostgresWhatwgUrl(trimmed);
    parsed.password = '';
    for (const key of [...parsed.searchParams.keys()]) {
      if (/^(?:password|passwd|pwd)$/i.test(key)) {
        parsed.searchParams.delete(key);
      }
    }
    const serialized = parsed.toString();
    return dummyHost ? serialized.replace(`@${DUMMY_UNIX_HOST}`, '@') : serialized;
  } catch {
    return redactPostgresUrl(trimmed).replace(/:\*\*\*@/g, '@');
  }
}

/**
 * Format a credential-free human-readable backend label for CLI and portal
 * displays (`postgres @ host:5432/database`). Never throws.
 */
export function formatPostgresBackendLabel(rawUrl: string): string {
  if (!rawUrl || !rawUrl.trim()) return 'postgres';
  try {
    const trimmed = rawUrl.trim();
    if (!/^postgres(?:ql)?:\/\//i.test(trimmed)) return 'postgres';
    const { url: parsed, dummyHost } = parsePostgresWhatwgUrl(trimmed);
    const rawHost =
      (dummyHost ? '' : parsed.hostname.replace(/^\[(.+)\]$/, '$1')) ||
      parsed.searchParams.get('host') ||
      'localhost';
    const hostDisplay = rawHost.includes(':') && !rawHost.startsWith('/') ? `[${rawHost}]` : rawHost;
    const port = parsed.port || '5432';
    const db = decodeURIComponent(parsed.pathname.replace(/^\/+/, '')) || 'postgres';
    return rawHost.startsWith('/')
      ? `postgres @ ${rawHost}/${db}`
      : `postgres @ ${hostDisplay}:${port}/${db}`;
  } catch {
    return 'postgres';
  }
}

/**
 * Resolve Layer-1 PostgreSQL connection profile from environment variables
 * (`SPANNERCG_SPANNER_BACKEND=postgres`, `SPANNERCG_BACKEND=postgres`, or
 * `SPANNERCG_POSTGRES_URL`). Returns `null` when Layer 1 does not target
 * PostgreSQL.
 */
export function resolvePostgresEnvProfile(
  env: NodeJS.ProcessEnv,
  ErrorCtor: ErrorConstructorLike,
  hasOmniTarget: boolean
): ResolvedPostgresProfile | null {
  const spannerBackend = env.SPANNERCG_SPANNER_BACKEND?.trim() || undefined;
  const genericBackend = env.SPANNERCG_BACKEND?.trim() || undefined;
  const pgUrl = env.SPANNERCG_POSTGRES_URL?.trim() || undefined;
  const envProject = env.SPANNERCG_SPANNER_PROJECT?.trim() || undefined;
  const envInstance = env.SPANNERCG_SPANNER_INSTANCE?.trim() || undefined;
  const envRegistryDb = env.SPANNERCG_REGISTRY_DATABASE?.trim() || undefined;

  if (spannerBackend && genericBackend && spannerBackend !== genericBackend) {
    throw new ErrorCtor(
      `Conflicting SPANNERCG_SPANNER_BACKEND="${spannerBackend}" and SPANNERCG_BACKEND="${genericBackend}".`
    );
  }

  const effectiveBackend = spannerBackend ?? genericBackend;
  const wantsPostgres =
    effectiveBackend === 'postgres' || (effectiveBackend === undefined && Boolean(pgUrl));
  if (!wantsPostgres) {
    return null;
  }

  if (hasOmniTarget) {
    throw new ErrorCtor(
      'SPANNERCG_SPANNER_ENDPOINT cannot be combined with PostgreSQL backend configuration.'
    );
  }
  if (envProject && envProject !== 'postgres') {
    throw new ErrorCtor(
      `SPANNERCG_SPANNER_PROJECT="${envProject}" cannot be used with backend=postgres (PostgreSQL uses fixed project "postgres").`
    );
  }
  if (envInstance && envInstance !== 'postgres') {
    throw new ErrorCtor(
      `SPANNERCG_SPANNER_INSTANCE="${envInstance}" cannot be used with backend=postgres (PostgreSQL uses fixed instance "postgres").`
    );
  }
  if (!pgUrl) {
    throw new ErrorCtor(
      'SPANNERCG_POSTGRES_URL is required when configuring PostgreSQL via environment variables.'
    );
  }

  const validatedUrl = validatePostgresUrl(pgUrl, ErrorCtor);
  return {
    profile: {
      backend: 'postgres',
      postgresUrl: validatedUrl,
      project: 'postgres',
      instance: 'postgres',
    },
    source: 'env',
    ...(envRegistryDb ? { registryDatabase: envRegistryDb } : {}),
  };
}

/**
 * Resolve Layer-1 PostgreSQL connection profile from `~/.config/spannercg/config.json`.
 * Returns `null` when the parsed JSON object does not target PostgreSQL.
 */
export function resolvePostgresFileProfile(
  rawObj: Record<string, unknown>,
  cfgPath: string,
  envRegistryDb: string | undefined,
  ErrorCtor: ErrorConstructorLike,
  hasOmniTarget: boolean
): ResolvedPostgresProfile | null {
  const rawBackend = typeof rawObj.backend === 'string' ? rawObj.backend.trim() : undefined;
  const rawPostgresUrl =
    typeof rawObj.postgresUrl === 'string' ? rawObj.postgresUrl.trim() : undefined;

  if (rawBackend !== 'postgres' && !rawPostgresUrl) {
    return null;
  }

  if (rawPostgresUrl && rawBackend !== 'postgres') {
    throw new ErrorCtor(
      `Malformed config in ${cfgPath}: "postgresUrl" is set without "backend": "postgres". Run \`spannercg setup --reconfigure\`.`
    );
  }

  const rawProject = typeof rawObj.project === 'string' ? rawObj.project.trim() : undefined;
  const rawInstance = typeof rawObj.instance === 'string' ? rawObj.instance.trim() : undefined;
  const fileRegistryDb =
    typeof rawObj.registryDatabase === 'string' ? rawObj.registryDatabase.trim() : undefined;

  if (hasOmniTarget) {
    throw new ErrorCtor(
      `Invalid backend "postgres" configuration in ${cfgPath}: "endpoint" cannot be combined with PostgreSQL. Run \`spannercg setup --reconfigure\`.`
    );
  }
  if (rawProject && rawProject !== 'postgres') {
    throw new ErrorCtor(
      `Invalid backend "postgres" configuration in ${cfgPath}: project "${rawProject}" must be omitted or "postgres". Run \`spannercg setup --reconfigure\`.`
    );
  }
  if (rawInstance && rawInstance !== 'postgres') {
    throw new ErrorCtor(
      `Invalid backend "postgres" configuration in ${cfgPath}: instance "${rawInstance}" must be omitted or "postgres". Run \`spannercg setup --reconfigure\`.`
    );
  }
  if (!rawPostgresUrl) {
    throw new ErrorCtor(
      `Invalid backend "postgres" configuration in ${cfgPath}: "postgresUrl" is required. Run \`spannercg setup --reconfigure\`.`
    );
  }

  const validatedUrl = validatePostgresUrl(rawPostgresUrl, ErrorCtor);
  const registryDatabase = envRegistryDb || fileRegistryDb || undefined;
  return {
    profile: {
      backend: 'postgres',
      postgresUrl: validatedUrl,
      project: 'postgres',
      instance: 'postgres',
    },
    source: 'file',
    ...(registryDatabase ? { registryDatabase } : {}),
  };
}

/**
 * Normalize coordinate options into a validated {@link PostgresConnectionProfile}.
 */
export function toPostgresConnectionProfile(
  backend: string | null | undefined,
  postgresUrl: string | null | undefined,
  project: string | null | undefined,
  instance: string | null | undefined,
  hasOmniTarget: boolean,
  ErrorCtor: ErrorConstructorLike
): PostgresConnectionProfile {
  if (backend !== 'postgres') {
    throw new ErrorCtor('PostgreSQL "postgresUrl" requires backend: "postgres".');
  }
  if (hasOmniTarget) {
    throw new ErrorCtor('PostgreSQL backend cannot be combined with a gRPC target.');
  }
  if (project && project !== 'postgres') {
    throw new ErrorCtor(
      `PostgreSQL backend uses fixed project "postgres" (received "${project}").`
    );
  }
  if (instance && instance !== 'postgres') {
    throw new ErrorCtor(
      `PostgreSQL backend uses fixed instance "postgres" (received "${instance}").`
    );
  }
  const effectiveUrl = postgresUrl?.trim() || process.env.SPANNERCG_POSTGRES_URL?.trim();
  if (!effectiveUrl) {
    throw new ErrorCtor(
      'PostgreSQL configuration requires "postgresUrl" (or SPANNERCG_POSTGRES_URL).'
    );
  }
  return {
    backend: 'postgres',
    postgresUrl: validatePostgresUrl(effectiveUrl, ErrorCtor),
    project: 'postgres',
    instance: 'postgres',
  };
}

function splitSqlTemplate(rawSql: string, quotedSchema: string): string[] {
  const noComments = rawSql
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('--'))
    .join('\n')
    .replace(/__PG_SCHEMA__/g, quotedSchema);

  return noComments
    .split(';')
    .map((stmt) => stmt.trim())
    .filter((stmt) => stmt.length > 0);
}

/**
 * Load `schema.graph.pg.sql` and render schema-qualified PostgreSQL DDL
 * statements for `schemaName` (validated strictly via {@link quotePgSchema}).
 */
export function renderPostgresGraphDdl(schemaName: string): string[] {
  const quotedSchema = quotePgSchema(schemaName);
  const ddlPath = path.join(__dirname, 'schema.graph.pg.sql');
  const raw = fs.readFileSync(ddlPath, 'utf8');
  return splitSqlTemplate(raw, quotedSchema);
}

/**
 * Load `schema.registry.pg.sql` and render schema-qualified PostgreSQL DDL
 * statements for `registryDatabase` (mapped via {@link toPgRegistrySchema} and
 * quoted strictly via {@link quotePgSchema}).
 */
export function renderPostgresRegistryDdl(registryDatabase?: string | null): string[] {
  const schemaName = toPgRegistrySchema(registryDatabase);
  const quotedSchema = quotePgSchema(schemaName);
  const ddlPath = path.join(__dirname, 'schema.registry.pg.sql');
  const raw = fs.readFileSync(ddlPath, 'utf8');
  return splitSqlTemplate(raw, quotedSchema);
}

/**
 * PostgreSQL Identifier Guards, UTF-8 / NUL Sanitization, Secret Redaction,
 * DDL Template Rendering, and Connection-Profile Helpers (`REQ-SEC-01`, `REQ-SEC-02`).
 *
 * Pure built-in Node/TS module (zero `pg` driver import) so config and profile
 * layers can validate and sanitize PostgreSQL coordinates without pulling in
 * socket drivers.
 */

import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { SpannerConfigError } from '../../db/connection-profile';

export const DEFAULT_PG_REGISTRY_SCHEMA = 'codegraph_registry';

/**
 * Disjoint allowlists for SpannerCG-managed PostgreSQL schemas:
 *  - Per-repo graph schemas: `cg-<slug>` (`1..60` lowercase alphanumeric / hyphen chars)
 *  - Shared registry schemas: `codegraph_registry` (or `codegraph-registry`), or
 *    `codegraph_registry_<slug>` (`1..44` lowercase alphanumeric / underscore chars)
 *
 * Keeping graph (`cg-*`) and registry (`codegraph_registry*`) namespaces strictly
 * disjoint guarantees a custom `--registry-db` can never collide with a repo's
 * `graph_database` schema (e.g. repo `reg/foo` -> `cg-reg-foo` vs registry
 * `reg-foo` -> `codegraph_registry_reg_foo`), and excludes `public`, `pg_*`,
 * and `information_schema`.
 */
export const PG_GRAPH_SCHEMA_RE = /^cg-[a-z0-9-]{1,60}$/;
export const PG_REGISTRY_SCHEMA_RE = /^codegraph[_-]registry(?:_[a-z0-9_]{1,44})?$/;
export const PG_SCHEMA_ALLOWLIST_RE =
  /^(?:cg-[a-z0-9-]{1,60}|codegraph[_-]registry(?:_[a-z0-9_]{1,44})?)$/;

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
      `Invalid PostgreSQL schema identifier "${String(schemaName)}": expected "codegraph_registry[_<slug>]" or "cg-<lowercase-alnum-hyphen>".`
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
 * PostgreSQL registry schema name (`codegraph_registry` or
 * `codegraph_registry_<slug>`) strictly disjoint from `cg-*` repo schemas.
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

  if (/^codegraph_registry_[a-z0-9_]{1,44}$/.test(trimmed)) {
    return trimmed;
  }

  const folded = trimmed.replace(/-/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '');
  let suffix = folded;
  if (suffix.length > 44) {
    const digest = createHash('sha256').update(trimmed).digest('hex').slice(0, 8);
    const prefix = suffix.slice(0, 35).replace(/_+$/g, '');
    suffix = `${prefix}_${digest}`;
  }
  const candidate = `codegraph_registry_${suffix}`;
  if (!PG_REGISTRY_SCHEMA_RE.test(candidate)) {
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

const CLOSING_DELIM_FOR: Readonly<Record<string, string>> = {
  '"': '"',
  "'": "'",
  '<': '>',
  '`': '`',
  '(': ')',
  '[': ']',
};

function redactPgUriRest(scheme: string, rest: string): string {
  const chosenAt = rest.lastIndexOf('@');
  if (chosenAt === -1) return `${scheme}${rest}`;

  const userinfo = rest.slice(0, chosenAt);
  const colonIdx = userinfo.indexOf(':');
  if (colonIdx === -1) {
    return `${scheme}${rest}`;
  }
  const userPart = userinfo.slice(0, colonIdx);
  return `${scheme}${userPart}:***@${rest.slice(chosenAt + 1)}`;
}

const SENSITIVE_PG_QUERY_KEY_RE = /^(?:password|passwd|pwd|sslpassword)$/i;

function isEncodedSensitivePgQueryKey(rawKey: string): boolean {
  if (!rawKey || !rawKey.includes('%')) return false;
  try {
    return SENSITIVE_PG_QUERY_KEY_RE.test(decodeURIComponent(rawKey));
  } catch {
    return false;
  }
}

function hasSensitivePgQueryParam(querySlice: string): boolean {
  if (/[?&](?:password|passwd|pwd|sslpassword)=/i.test(querySlice)) return true;
  if (!querySlice.includes('%')) return false;
  for (const m of querySlice.matchAll(/[?&]([^=?&#\s%]*%[0-9a-fA-F]{2}[^=?&#\s]*)=/g)) {
    if (isEncodedSensitivePgQueryKey(m[1] ?? '')) return true;
  }
  return false;
}

const BARE_HOST_PORT_OR_PATH_RE =
  /^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+)(?::\d+|\/[^\s"'>`)]*)/;

const HOST_WITH_OPT_PORT_AND_PATH_RE =
  /^(?:\/.*|(?:\[[0-9a-fA-F:]+\]|[^:/?#\s]+)(?::\d{1,5})?(?:\/.*)?)$/;

function redactQueryPasswordsInUri(
  uri: string,
  opts?: { allowWhitespace?: boolean }
): string {
  // If `?password=` sits inside an unencoded userinfo secret before `@host`
  // (including digit-leading secrets like `user:9secret?password=x@host:5432/db`,
  // slash secrets like `user:secret/sub?password=x@host:5432/db`, or `@` secrets
  // like `user:p@ss?password=x@host:5432/db`), leave `@host` intact so
  // `redactPgUriRest` scrubs the entire userinfo first, after which a second
  // `redactQueryPasswordsInUri` pass scrubs real query parameters.
  const qIdx = uri.indexOf('?');
  if (qIdx !== -1) {
    const beforeQuery = uri.slice(0, qIdx);
    const lastAtInUri = uri.lastIndexOf('@');
    if (lastAtInUri > qIdx) {
      const hostAndPathBeforeQ = beforeQuery.includes('@')
        ? beforeQuery.slice(beforeQuery.lastIndexOf('@') + 1)
        : beforeQuery;
      const afterLastAt = uri.slice(lastAtInUri + 1);
      if (
        !HOST_WITH_OPT_PORT_AND_PATH_RE.test(hostAndPathBeforeQ) ||
        (!hostAndPathBeforeQ.includes('/') &&
          !hostAndPathBeforeQ.includes(':') &&
          BARE_HOST_PORT_OR_PATH_RE.test(afterLastAt))
      ) {
        return uri;
      }
    }
  }
  // Pass A: fast literal match spanning `@` and `#` (and whitespace in single-URL mode) up to `&` or end.
  const literalPattern = opts?.allowWhitespace
    ? /([?&](?:password|passwd|pwd|sslpassword)=)([^&]*)/gi
    : /([?&](?:password|passwd|pwd|sslpassword)=)([^&\s]*)/gi;
  let scrubbed = uri.replace(literalPattern, '$1***');

  // Pass B: strictly O(N) percent-encoded key pass (`?` and `%` excluded from prefix class so
  // nested `?` never swallow subsequent params and repeated `?`/`%` never backtrack).
  if (scrubbed.includes('%')) {
    const encodedPattern = opts?.allowWhitespace
      ? /([?&])([^=?&#\s%]*%[0-9a-fA-F]{2}[^=?&#\s]*)(=)([^&]*)/g
      : /([?&])([^=?&#\s%]*%[0-9a-fA-F]{2}[^=?&#\s]*)(=)([^&\s]*)/g;
    scrubbed = scrubbed.replace(encodedPattern, (full, sep: string, rawKey: string, eq: string) =>
      isEncodedSensitivePgQueryKey(rawKey) ? `${sep}${rawKey}${eq}***` : full
    );
  }
  return scrubbed;
}

function formatSafeParsedPostgresUrl(parsed: URL, dummyHost: boolean): string {
  const clone = new URL(parsed.toString());
  clone.password = '';
  clone.hash = '';
  for (const key of [...clone.searchParams.keys()]) {
    if (/^(?:password|passwd|pwd|sslpassword)$/i.test(key)) {
      clone.searchParams.delete(key);
    }
  }
  const serialized = clone.toString();
  return dummyHost ? serialized.replace(`@${DUMMY_UNIX_HOST}`, '@') : serialized;
}

/**
 * Scrub passwords and secret tokens from PostgreSQL URLs (including single-slash
 * `postgresql:/user:secret@host/db` typos, bare `user:secret@host:5432/db` tokens,
 * and malformed unencoded passwords containing `/`, `?`, `#`, `:`, `@`, `(`, `)`,
 * quotes, or spaces), query parameters (`password`, `passwd`, `pwd`, `sslpassword`),
 * and libpq key-value connection strings (including unterminated quotes and trailing
 * backslashes, in strictly O(N) linear time).
 */
export function redactPostgresUrl(input: string): string {
  if (!input) return input;

  let out = input;

  // 0. Standalone single-URI input (handles `scheme://` and single-slash `postgres[ql]:/` with spaces)
  const standaloneMatch =
    /^(\s*)((?:[a-z][a-z0-9+.-]*:\/\/|postgres(?:ql)?:\/(?!\/)))([\s\S]+?)(\s*)$/i.exec(out);
  if (standaloneMatch) {
    const [, lead, scheme, body, trail] = standaloneMatch;
    const qOrHashIdx = body!.search(/[?#]/);
    const isSingleUri =
      !/[a-z][a-z0-9+.-]*:\/\//i.test(body!) &&
      !/[\r\n]/.test(body!) &&
      (!/\s/.test(body!) ||
        (body!.includes('@') && !/\s/.test(body!.slice(body!.lastIndexOf('@') + 1))) ||
        (qOrHashIdx !== -1 &&
          !/\s/.test(body!.slice(0, qOrHashIdx)) &&
          hasSensitivePgQueryParam(body!.slice(qOrHashIdx))));
    if (isSingleUri) {
      const pass1 = redactQueryPasswordsInUri(body!, { allowWhitespace: true });
      const pass2 = redactPgUriRest(scheme!, pass1);
      out = `${lead}${redactQueryPasswordsInUri(pass2, { allowWhitespace: true })}${trail}`;
    }
  }

  // 1. Scrub URI tokens (including single-slash `postgres[ql]:/` typos) embedded in logs/stacks.
  out = out.replace(
    /(?:(["'<`(\[])|(?<![a-z]))((?:[a-z][a-z0-9+.-]*:\/\/|postgres(?:ql)?:\/(?!\/)))(\S+)/gi,
    (_full, openDelim: string | undefined, scheme: string, rawTail: string) => {
      const lead = openDelim ?? '';
      let inner = rawTail;
      let suffix = '';
      if (lead) {
        const expectedClose = CLOSING_DELIM_FOR[lead];
        if (expectedClose) {
          const closeMatch = new RegExp(`(\\${expectedClose}[.,;:!?)]*)$`).exec(inner);
          if (closeMatch) {
            suffix = closeMatch[1]!;
            inner = inner.slice(0, -suffix.length);
          }
        }
      }
      const redactedUri = redactQueryPasswordsInUri(
        redactPgUriRest(scheme, redactQueryPasswordsInUri(inner))
      );
      return `${lead}${redactedUri}${suffix}`;
    }
  );

  // 1b. Scrub scheme-less `user:secret@host:port/db` or `user:secret@host/db` tokens.
  out = out.replace(/\S+/g, (token) => {
    if (!token.includes('@') || !token.includes(':') || /:\//.test(token)) {
      return token;
    }
    let lead = '';
    let core = token;
    if (core.length > 0 && CLOSING_DELIM_FOR[core[0]!]) {
      lead = core[0]!;
      core = core.slice(1);
    }
    const lastAt = core.lastIndexOf('@');
    if (lastAt <= 0) return token;
    const afterAt = core.slice(lastAt + 1);
    if (!BARE_HOST_PORT_OR_PATH_RE.test(afterAt)) return token;
    const userinfo = core.slice(0, lastAt);
    const colonIdx = userinfo.indexOf(':');
    if (colonIdx === -1) return token;
    const redactedAfter = redactQueryPasswordsInUri(afterAt);
    return `${lead}${userinfo.slice(0, colonIdx)}:***@${redactedAfter}`;
  });

  // 2a. Scrub any remaining bare literal query parameters (`?password=`, `&sslpassword=`, spanning `#` and `@`)
  out = out.replace(
    /([?&](?:password|passwd|pwd|sslpassword)=)([^&\s"'>`]*)/gi,
    '$1***'
  );
  // 2b. Scrub percent-encoded bare query parameter keys (`?pass%77ord=`, `&sslpass%77ord=`) in O(N) time
  if (out.includes('%')) {
    out = out.replace(
      /([?&])([^=?&#\s"'>`%]*%[0-9a-fA-F]{2}[^=?&#\s"'>`]*)(=)([^&\s"'>`]*)/g,
      (full, sep: string, rawKey: string, eq: string) =>
        isEncodedSensitivePgQueryKey(rawKey) ? `${sep}${rawKey}${eq}***` : full
    );
  }

  // 3. Linear-time O(N) libpq / DSN key=value scrubber (excludes URI `?`/`&` query params):
  //    - Zero backtracking (`[^'\\]` / `[^"\\]` disjoint from `\\`)
  //    - Handles unterminated quotes AND trailing `\` at EOF (`\\(?:[\s\S]|$)`)
  out = out.replace(
    /(?<![?&])(\b(?:password|passwd|pwd|sslpassword)\s*=\s*)(?:'(?:\\(?:[\s\S]|$)|[^'\\])*(?:'|$)|"(?:\\(?:[\s\S]|$)|[^"\\])*(?:"|$)|[^\s&;'"]*)/gi,
    '$1***'
  );

  return out;
}

const PRESERVED_PG_ERROR_PROPS = [
  'code',
  'sqlState',
  'grpcCode',
  'severity',
  'detail',
  'hint',
  'where',
  'internalQuery',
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

const MAX_ERROR_CAUSE_DEPTH = 8;

function redactPostgresErrorInternal(
  err: unknown,
  seen: Set<unknown>,
  depth: number
): Error {
  if (depth > MAX_ERROR_CAUSE_DEPTH) {
    return new Error('[Max error cause depth exceeded]');
  }
  if (err && typeof err === 'object') {
    if (seen.has(err)) {
      return new Error('[Circular error cause]');
    }
    seen.add(err);
  }

  if (err instanceof Error) {
    const rawAggErrors = (err as { errors?: unknown }).errors;
    const redactedSubErrors = Array.isArray(rawAggErrors)
      ? rawAggErrors.map((sub) => redactPostgresErrorInternal(sub, seen, depth + 1))
      : undefined;

    let cleanMsg = redactPostgresUrl(err.message);
    if (!cleanMsg && redactedSubErrors && redactedSubErrors.length > 0) {
      const subSummaries = redactedSubErrors.map((sub) => sub.message).filter(Boolean);
      const errCode = (err as { code?: unknown }).code;
      const codeSuffix = typeof errCode === 'string' && errCode ? ` (${errCode})` : '';
      cleanMsg =
        subSummaries.length > 0
          ? `${err.name || 'AggregateError'}${codeSuffix}: ${subSummaries.join('; ')}`
          : `${err.name || 'AggregateError'}${codeSuffix}`;
    }

    const wrapped: Error =
      redactedSubErrors !== undefined
        ? new AggregateError(redactedSubErrors, cleanMsg)
        : new Error(cleanMsg);
    wrapped.name = err.name || (redactedSubErrors ? 'AggregateError' : 'Error');
    if (typeof err.stack === 'string') {
      wrapped.stack = redactPostgresUrl(err.stack);
    }

    const src = err as unknown as Record<string, unknown>;
    const dst = wrapped as unknown as Record<string, unknown>;
    for (const key of PRESERVED_PG_ERROR_PROPS) {
      const val = src[key];
      if (val !== undefined) {
        dst[key] = typeof val === 'string' ? redactPostgresUrl(val) : val;
      }
    }
    if ('cause' in src && src.cause !== undefined) {
      dst.cause = redactPostgresErrorInternal(src.cause, seen, depth + 1);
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

/**
 * Return an `Error` (or `AggregateError`) instance with all PostgreSQL
 * credentials/URLs scrubbed from `message`, `stack`, `detail`, `hint`,
 * `AggregateError.errors`, and cyclic/nested `cause` chains.
 */
export function redactPostgresError(err: unknown): Error {
  return redactPostgresErrorInternal(err, new Set<unknown>(), 0);
}

const DUMMY_UNIX_HOST = '__cg_no_host__';

/**
 * Parse a `postgres://` / `postgresql://` URI with WHATWG `URL`, supporting
 * libpq empty-host Unix socket URIs with userinfo (`postgresql://user@/db?host=/var/run/postgresql`).
 */
export function parsePostgresWhatwgUrl(trimmed: string): { url: URL; dummyHost: boolean } {
  const afterScheme = trimmed.replace(/^postgres(?:ql)?:\/\//i, '');
  // Guard against unencoded `/`, `?`, `#`, or `@` inside userinfo before `@host`,
  // which WHATWG URL would otherwise misparse into `pathname` (e.g. `user:5432/secret@host/db`).
  const slashOrQueryIdx = afterScheme.search(/[/?#]/);
  const firstAtIdx = afterScheme.indexOf('@');
  if (firstAtIdx !== -1) {
    if (slashOrQueryIdx !== -1 && slashOrQueryIdx < firstAtIdx) {
      throw new Error('Unencoded delimiter in PostgreSQL URL userinfo');
    }
    const secondAt = afterScheme.indexOf('@', firstAtIdx + 1);
    if (secondAt !== -1 && (slashOrQueryIdx === -1 || secondAt < slashOrQueryIdx)) {
      throw new Error('Unencoded @ in PostgreSQL URL authority');
    }
  }

  try {
    return { url: new URL(trimmed), dummyHost: false };
  } catch {
    const withDummy = trimmed.replace(
      /^(postgres(?:ql)?:\/\/[^/?#@]*?)@(?=[/?#]|$)/i,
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
 * every failure path.
 */
export function validatePostgresUrl(
  raw: string,
  ErrorCtor?: ErrorConstructorLike
): string {
  const Ctor = ErrorCtor ?? SpannerConfigError;
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Ctor(
      'PostgreSQL connection URL cannot be empty (expected postgresql://user@host:5432/database).'
    );
  }
  const trimmed = raw.trim();
  // Pre-parse & parse-error branches NEVER echo raw unparsed URL text so
  // malformed/typo strings can never leak embedded credentials by construction.
  if (!/^postgres(?:ql)?:\/\//i.test(trimmed)) {
    throw new Ctor(
      'Invalid PostgreSQL URL (<redacted>): expected "postgresql://" or "postgres://" scheme.'
    );
  }
  if (/\s/.test(trimmed)) {
    throw new Ctor(
      'Malformed PostgreSQL URL (<redacted>): whitespace in URL must be percent-encoded.'
    );
  }
  if (trimmed.includes('#')) {
    throw new Ctor(
      'Malformed PostgreSQL URL (<redacted>): URL fragments ("#") are not supported (percent-encode "#" as "%23" in credentials).'
    );
  }

  let parsed: URL;
  let dummyHost = false;
  try {
    ({ url: parsed, dummyHost } = parsePostgresWhatwgUrl(trimmed));
  } catch {
    throw new Ctor(
      'Malformed PostgreSQL URL (<redacted>): could not parse URI (percent-encode special characters in credentials).'
    );
  }

  if (
    parsed.pathname.includes('@') ||
    parsed.hostname.includes('@') ||
    parsed.search.includes('@') ||
    parsed.hash.includes('@')
  ) {
    throw new Ctor(
      'Malformed PostgreSQL URL (<redacted>): unencoded "@" in URI (percent-encode "@" as "%40").'
    );
  }

  // Post-parse branches display exclusively a credential-cleared WHATWG URL clone.
  const safeParsedDisplay = () => formatSafeParsedPostgresUrl(parsed, dummyHost);

  const queryHost = parsed.searchParams.get('host')?.trim();
  const host = dummyHost ? '' : parsed.hostname.replace(/^\[(.+)\]$/, '$1').trim();
  if (!host && !queryHost) {
    throw new Ctor(
      `Invalid PostgreSQL URL "${safeParsedDisplay()}": missing hostname.`
    );
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!/^\d+$/.test(parsed.port) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Ctor(
        `Invalid port "${parsed.port}" in PostgreSQL URL "${safeParsedDisplay()}": port must be between 1 and 65535.`
      );
    }
  }

  const sslMode = parsed.searchParams.get('sslmode')?.trim().toLowerCase();
  if (sslMode && !ALLOWED_PG_SSL_MODES.has(sslMode)) {
    throw new Ctor(
      `Unsupported sslmode "${sslMode}" in PostgreSQL URL "${safeParsedDisplay()}": expected one of ${[...ALLOWED_PG_SSL_MODES].join(', ')}.`
    );
  }

  return trimmed;
}

/**
 * Strip embedded userinfo passwords and `password`/`passwd`/`pwd`/`sslpassword`
 * query parameters from a validated PostgreSQL URL so `~/.config/spannercg/config.json`
 * stores non-secret connection coordinates only (`REQ-SEC-02`).
 *
 * Fails closed by throwing a redacted {@link SpannerConfigError} if the URL
 * cannot be strictly parsed or still contains unexpected credential markers.
 */
export function stripPostgresUrlCredentials(raw: string): string {
  const validated = validatePostgresUrl(raw, SpannerConfigError);
  const { url: parsed, dummyHost } = parsePostgresWhatwgUrl(validated);

  parsed.password = '';
  for (const key of [...parsed.searchParams.keys()]) {
    if (/^(?:password|passwd|pwd|sslpassword)$/i.test(key)) {
      parsed.searchParams.delete(key);
    }
  }

  const serialized = parsed.toString();
  const clean = dummyHost ? serialized.replace(`@${DUMMY_UNIX_HOST}`, '@') : serialized;

  // Fail-closed post-condition check across authority, pathname, search, and hash:
  const withoutScheme = clean.replace(/^postgres(?:ql)?:\/\//i, '');
  const totalAtCount = withoutScheme.split('@').length - 1;
  const authorityEnd = withoutScheme.search(/[/?#]/);
  const authority = authorityEnd === -1 ? withoutScheme : withoutScheme.slice(0, authorityEnd);
  const atPos = authority.indexOf('@');
  if (
    clean.includes('#') ||
    parsed.pathname.includes('@') ||
    parsed.search.includes('@') ||
    parsed.hash !== '' ||
    (parsed.username === '' && totalAtCount !== 0) ||
    (parsed.username !== '' && (totalAtCount !== 1 || atPos === -1 || authority.slice(0, atPos).includes(':')))
  ) {
    throw new SpannerConfigError(
      'Refusing to persist PostgreSQL URL with ambiguous userinfo (<redacted>).'
    );
  }

  return clean;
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

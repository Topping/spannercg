/**
 * Copyright 2026 Google LLC
 *
 * Use of this source code is governed by an MIT-style
 * license that can be found in the LICENSE file or at
 * https://opensource.org/licenses/MIT.
 */

/**
 * Discriminated-union Spanner connection profile (`cloud` vs `omni`),
 * loopback-only Omni endpoint validation, and two-layer configuration
 * resolution (All-from-Env OR All-from-File for Layer 1 connection identity;
 * per-run target selectors in Layer 2).
 */

import * as fs from 'fs';
import { globalConfigPath } from '../setup/global-config';
import { formatPostgresBackendLabel, resolvePostgresEnvProfile, resolvePostgresFileProfile, toPostgresConnectionProfile, type PostgresConnectionProfile } from '../backends/postgres/pg-ident';

export type SpannerBackendKind = 'cloud' | 'omni' | 'postgres';

export type SpannerConnectionProfile =
  | {
      readonly backend: 'cloud';
      readonly instance: string;
      readonly project?: string;
    }
  | {
      readonly backend: 'omni';
      readonly endpoint: string;
      readonly project: 'default';
      readonly instance: 'default';
    }
  | PostgresConnectionProfile;

export interface ResolvedConnectionProfile {
  readonly profile: SpannerConnectionProfile;
  readonly source: 'env' | 'file';
  readonly registryDatabase?: string;
}

export class SpannerConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SpannerConfigError';
  }
}

export const DEFAULT_OMNI_PORT = 15000;
export const DEFAULT_OMNI_ENDPOINT = `localhost:${DEFAULT_OMNI_PORT}`;

export interface ParsedOmniEndpoint {
  readonly host: string;
  readonly port: number;
  readonly normalized: string;
  readonly portWarning?: string;
  readonly warning?: string;
}

const REMOVED_REGISTRY_ENV_VARS = [
  'SPANNERCG_REGISTRY_PROJECT',
  'SPANNERCG_REGISTRY_INSTANCE',
  'SPANNERCG_REGISTRY_ENDPOINT',
] as const;

function isIpv4Loopback(host: string): boolean {
  const m = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  for (let i = 1; i <= 3; i++) {
    const part = m[i]!;
    if (part.length > 1 && part.startsWith('0')) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isIpv6Loopback(host: string): boolean {
  return host === '::1' || /^0(:0){6}:1$/.test(host);
}

function isUnspecifiedListenHost(host: string): boolean {
  return host === '0.0.0.0' || host === '::' || /^0(:0){7}$/.test(host);
}

/**
 * Parse and validate a local Spanner Omni gRPC endpoint.
 *
 * Accepts `host:port`, `[ipv6]:port`, bare `host` (default port 15000), and
 * `http://` or `grpc://` prefixes with an optional single trailing `/`.
 * Restricts hosts to local loopback (`localhost`, `127.0.0.0/8`, or `::1`).
 */
export function parseOmniEndpoint(raw: string): ParsedOmniEndpoint {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new SpannerConfigError(
      'Spanner Omni endpoint cannot be empty (expected local host:port, e.g. localhost:15000).'
    );
  }

  let s = raw.trim();

  if (/^https:\/\//i.test(s)) {
    throw new SpannerConfigError(
      `Invalid Spanner Omni endpoint "${raw}": "https://" is not supported for local Spanner Omni (use plaintext loopback host:port, e.g. localhost:15000).`
    );
  }

  if (/^(http|grpc):\/\//i.test(s)) {
    s = s.replace(/^(http|grpc):\/\//i, '');
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    throw new SpannerConfigError(
      `Invalid Spanner Omni endpoint "${raw}": unsupported URL scheme (use host:port, e.g. localhost:15000).`
    );
  }

  if (s.endsWith('/')) {
    s = s.slice(0, -1);
  }

  if (!s || s.includes('@') || s.includes('/') || s.includes('?') || s.includes('#')) {
    throw new SpannerConfigError(
      `Invalid Spanner Omni endpoint "${raw}": URL userinfo (@), paths (/), queries (?), and fragments (#) are not allowed. Use host:port (e.g. localhost:15000).`
    );
  }

  let rawHost: string;
  let portStr: string | undefined;

  if (s.startsWith('[')) {
    const m = /^\[([^\]]+)\](?::(.*))?$/.exec(s);
    if (!m) {
      throw new SpannerConfigError(
        `Invalid IPv6 Spanner Omni endpoint "${raw}": expected [::1] or [::1]:15000.`
      );
    }
    rawHost = m[1]!.toLowerCase();
    portStr = m[2];
  } else if ((s.match(/:/g) || []).length > 1) {
    rawHost = s.toLowerCase();
    portStr = undefined;
  } else {
    const colonIdx = s.indexOf(':');
    if (colonIdx === -1) {
      rawHost = s.toLowerCase();
      portStr = undefined;
    } else {
      rawHost = s.slice(0, colonIdx).toLowerCase();
      portStr = s.slice(colonIdx + 1);
    }
  }

  if (!rawHost) {
    throw new SpannerConfigError(
      `Invalid Spanner Omni endpoint "${raw}": missing hostname.`
    );
  }

  if (isUnspecifiedListenHost(rawHost)) {
    throw new SpannerConfigError(
      `Invalid Spanner Omni endpoint "${raw}": 0.0.0.0 / :: is a listen address; use 127.0.0.1 or localhost.`
    );
  }

  const isAllowedLoopback =
    rawHost === 'localhost' ||
    isIpv4Loopback(rawHost) ||
    isIpv6Loopback(rawHost);

  if (!isAllowedLoopback) {
    throw new SpannerConfigError(
      `Invalid Spanner Omni endpoint "${raw}": host "${rawHost}" is not a local loopback address. ` +
      'Spanner Omni in SpannerCG is supported for local single-machine use only (localhost, 127.0.0.0/8, or ::1). ' +
      'For shared or remote deployments, use Google Cloud Spanner.'
    );
  }

  let port = DEFAULT_OMNI_PORT;
  if (portStr !== undefined) {
    if (!/^\d+$/.test(portStr)) {
      throw new SpannerConfigError(
        `Invalid port "${portStr}" in Spanner Omni endpoint "${raw}": port must be an integer between 1 and 65535.`
      );
    }
    const parsedPort = Number(portStr);
    if (!Number.isInteger(parsedPort) || parsedPort <= 0 || parsedPort > 65535) {
      throw new SpannerConfigError(
        `Invalid port "${portStr}" in Spanner Omni endpoint "${raw}": port must be between 1 and 65535.`
      );
    }
    port = parsedPort;
  }

  const host = isIpv6Loopback(rawHost) ? '::1' : rawHost;
  const normalized = host === '::1' ? `[::1]:${port}` : `${host}:${port}`;

  let portWarning: string | undefined;
  if (port === 5432) {
    portWarning = "5432 is PGAdapter; use Omni's gRPC port, default 15000.";
  } else if (port === 15026) {
    portWarning = '15026 is the Omni web console; use gRPC port 15000.';
  }

  return {
    host,
    port,
    normalized,
    ...(portWarning ? { portWarning, warning: portWarning } : {}),
  };
}

/**
 * Resolve the machine/environment Spanner connection profile using the
 * two-layer model:
 *  - Layer 1 (Connection Profile): All-from-Env OR All-from-File, never mixed.
 *  - Layer 2 (Target Selectors): `SPANNERCG_REGISTRY_DATABASE` overrides
 *    `file.registryDatabase`.
 *
 * Throws `SpannerConfigError` on removed `SPANNERCG_REGISTRY_{PROJECT,INSTANCE,ENDPOINT}`
 * variables or invalid/conflicting combinations.
 */
export function resolveConnectionProfile(
  env: NodeJS.ProcessEnv = process.env
): ResolvedConnectionProfile | null {
  for (const key of REMOVED_REGISTRY_ENV_VARS) {
    const val = env[key]?.trim();
    if (val) {
      throw new SpannerConfigError(
        `${key} has been removed. Configure Spanner using the single SPANNERCG_SPANNER_* namespace ` +
        '(SPANNERCG_SPANNER_BACKEND=cloud|omni, SPANNERCG_SPANNER_INSTANCE, SPANNERCG_SPANNER_PROJECT, or SPANNERCG_SPANNER_ENDPOINT).'
      );
    }
  }

  const envBackend = env.SPANNERCG_SPANNER_BACKEND?.trim() || env.SPANNERCG_BACKEND?.trim() || undefined;
  const envEndpoint = env.SPANNERCG_SPANNER_ENDPOINT?.trim() || undefined;
  const envProject = env.SPANNERCG_SPANNER_PROJECT?.trim() || undefined;
  const envInstance = env.SPANNERCG_SPANNER_INSTANCE?.trim() || undefined;
  const envRegistryDb = env.SPANNERCG_REGISTRY_DATABASE?.trim() || undefined;

  const pgEnv = resolvePostgresEnvProfile(env, SpannerConfigError, Boolean(envEndpoint));
  if (pgEnv) return pgEnv;

  const hasLayer1Env = Boolean(envBackend || envEndpoint || envProject || envInstance);

  if (hasLayer1Env) {
    if (envBackend !== undefined && envBackend !== 'cloud' && envBackend !== 'omni') {
      throw new SpannerConfigError(
        `Invalid SPANNERCG_SPANNER_BACKEND="${envBackend}": expected "cloud" or "omni".`
      );
    }
    const backend: SpannerBackendKind = envBackend ?? 'cloud';

    if (backend === 'omni') {
      if (envProject && envProject !== 'default') {
        throw new SpannerConfigError(
          `SPANNERCG_SPANNER_PROJECT="${envProject}" cannot be used with SPANNERCG_SPANNER_BACKEND=omni (Spanner Omni uses fixed project "default").`
        );
      }
      if (envInstance && envInstance !== 'default') {
        throw new SpannerConfigError(
          `SPANNERCG_SPANNER_INSTANCE="${envInstance}" cannot be used with SPANNERCG_SPANNER_BACKEND=omni (Spanner Omni uses fixed instance "default").`
        );
      }
      const parsed = parseOmniEndpoint(envEndpoint ?? DEFAULT_OMNI_ENDPOINT);
      return {
        profile: {
          backend: 'omni',
          endpoint: parsed.normalized,
          project: 'default',
          instance: 'default',
        },
        source: 'env',
        ...(envRegistryDb ? { registryDatabase: envRegistryDb } : {}),
      };
    }

    if (envEndpoint) {
      throw new SpannerConfigError(
        'SPANNERCG_SPANNER_ENDPOINT requires SPANNERCG_SPANNER_BACKEND=omni (Cloud Spanner connects via SPANNERCG_SPANNER_INSTANCE).'
      );
    }
    if (!envInstance) {
      throw new SpannerConfigError(
        'SPANNERCG_SPANNER_INSTANCE is required when configuring Cloud Spanner via environment variables.'
      );
    }
    return {
      profile: {
        backend: 'cloud',
        instance: envInstance,
        ...(envProject ? { project: envProject } : {}),
      },
      source: 'env',
      ...(envRegistryDb ? { registryDatabase: envRegistryDb } : {}),
    };
  }

  // Layer 1 from ~/.config/spannercg/config.json
  const cfgPath = globalConfigPath(env);
  let raw: string;
  try {
    raw = fs.readFileSync(cfgPath, 'utf8');
  } catch {
    return null;
  }
  let rawObj: Record<string, unknown> | null = null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      rawObj = parsed as Record<string, unknown>;
    } else {
      process.stderr.write(
        `[spannercg] Warning: ignoring malformed config file at ${cfgPath} (expected a JSON object). Run \`spannercg setup --reconfigure\`.\n`
      );
      return null;
    }
  } catch {
    process.stderr.write(
      `[spannercg] Warning: ignoring corrupt JSON in ${cfgPath}. Run \`spannercg setup --reconfigure\`.\n`
    );
    return null;
  }
  if (!rawObj) return null;

  const rawBackend = typeof rawObj.backend === 'string' ? rawObj.backend.trim() : undefined;
  const rawEndpoint = typeof rawObj.endpoint === 'string' ? rawObj.endpoint.trim() : undefined;
  const rawProject = typeof rawObj.project === 'string' ? rawObj.project.trim() : undefined;
  const rawInstance = typeof rawObj.instance === 'string' ? rawObj.instance.trim() : undefined;
  const fileRegistryDb = typeof rawObj.registryDatabase === 'string' ? rawObj.registryDatabase.trim() : undefined;

  const pgFile = resolvePostgresFileProfile(rawObj, cfgPath, envRegistryDb, SpannerConfigError, Boolean(rawEndpoint));
  if (pgFile) return pgFile;

  if (!rawBackend && !rawEndpoint && !rawProject && !rawInstance) {
    return null;
  }

  if (rawBackend !== undefined && rawBackend !== 'cloud' && rawBackend !== 'omni') {
    throw new SpannerConfigError(
      `Invalid backend "${rawBackend}" in ${cfgPath}: expected "cloud" or "omni". Run \`spannercg setup --reconfigure\`.`
    );
  }

  const backend: SpannerBackendKind = rawBackend ?? 'cloud';
  if (backend === 'omni') {
    if (rawProject && rawProject !== 'default') {
      throw new SpannerConfigError(
        `Malformed Spanner Omni config in ${cfgPath}: project "${rawProject}" must be omitted or "default". Run \`spannercg setup --reconfigure\`.`
      );
    }
    if (rawInstance && rawInstance !== 'default') {
      throw new SpannerConfigError(
        `Malformed Spanner Omni config in ${cfgPath}: instance "${rawInstance}" must be omitted or "default". Run \`spannercg setup --reconfigure\`.`
      );
    }
    const parsed = parseOmniEndpoint(rawEndpoint ?? DEFAULT_OMNI_ENDPOINT);
    const registryDatabase = envRegistryDb || fileRegistryDb || undefined;
    return {
      profile: {
        backend: 'omni',
        endpoint: parsed.normalized,
        project: 'default',
        instance: 'default',
      },
      source: 'file',
      ...(registryDatabase ? { registryDatabase } : {}),
    };
  }

  if (rawEndpoint) {
    throw new SpannerConfigError(
      `Malformed Spanner config in ${cfgPath}: "endpoint" is set without "backend": "omni". Run \`spannercg setup --reconfigure\`.`
    );
  }
  if (!rawInstance) {
    throw new SpannerConfigError(
      `Incomplete Cloud Spanner config in ${cfgPath}: "instance" is required. Run \`spannercg setup --reconfigure\`.`
    );
  }
  const registryDatabase = envRegistryDb || fileRegistryDb || undefined;
  return {
    profile: {
      backend: 'cloud',
      instance: rawInstance,
      ...(rawProject ? { project: rawProject } : {}),
    },
    source: 'file',
    ...(registryDatabase ? { registryDatabase } : {}),
  };
}

export interface SpannerCoordsLike {
  backend?: SpannerBackendKind | null;
  gcpProjectId?: string | null;
  project?: string | null;
  instance?: string | null;
  endpoint?: string | null;
  postgresUrl?: string | null;
}

/**
 * Normalize a config/options object into a validated `SpannerConnectionProfile`.
 * `backend` defaults to `'cloud'` when omitted; `'omni'` is never inferred from
 * `endpoint` alone (an `endpoint` without `backend: 'omni'` throws `SpannerConfigError`).
 */
export function toConnectionProfile(cfg: SpannerCoordsLike): SpannerConnectionProfile {
  const backend: SpannerBackendKind = cfg.backend ?? 'cloud';
  if (backend === 'postgres' || cfg.postgresUrl) return toPostgresConnectionProfile(backend, cfg.postgresUrl, cfg.gcpProjectId ?? cfg.project, cfg.instance, Boolean(cfg.endpoint), SpannerConfigError);
  if (backend !== 'cloud' && backend !== 'omni') {
    throw new SpannerConfigError(`Invalid Spanner backend "${String(backend)}": expected "cloud" or "omni".`);
  }
  if (backend === 'cloud' && cfg.endpoint) {
    throw new SpannerConfigError('Spanner "endpoint" requires backend: "omni".');
  }
  if (backend === 'omni') {
    const project = cfg.gcpProjectId ?? cfg.project;
    if (project && project !== 'default') {
      throw new SpannerConfigError(
        `Spanner Omni uses fixed project "default" (received "${project}").`
      );
    }
    if (cfg.instance && cfg.instance !== 'default') {
      throw new SpannerConfigError(
        `Spanner Omni uses fixed instance "default" (received "${cfg.instance}").`
      );
    }
    const parsed = parseOmniEndpoint(cfg.endpoint ?? DEFAULT_OMNI_ENDPOINT);
    return {
      backend: 'omni',
      endpoint: parsed.normalized,
      project: 'default',
      instance: 'default',
    };
  }
  if (!cfg.instance) {
    throw new SpannerConfigError('Cloud Spanner configuration requires an "instance" id.');
  }
  const project = cfg.gcpProjectId ?? cfg.project;
  return {
    backend: 'cloud',
    instance: cfg.instance,
    ...(project ? { project } : {}),
  };
}

/**
 * Convert a `SpannerConnectionProfile` into the flat coordinate fields used by
 * `SpannerBackendConfig`, `RegistryConfig`, and `SpannerStoreOptions`.
 */
export function fromConnectionProfile(
  profile: SpannerConnectionProfile,
  database?: string
): {
  backend: SpannerBackendKind;
  gcpProjectId?: string;
  instance: string;
  database?: string;
  endpoint?: string;
  postgresUrl?: string;
} {
  if (profile.backend === 'postgres') return { backend: 'postgres', gcpProjectId: 'postgres', instance: 'postgres', ...(database !== undefined ? { database } : {}), postgresUrl: profile.postgresUrl };
  if (profile.backend === 'omni') {
    return {
      backend: 'omni',
      gcpProjectId: 'default',
      instance: 'default',
      ...(database !== undefined ? { database } : {}),
      endpoint: profile.endpoint,
    };
  }
  return {
    backend: 'cloud',
    ...(profile.project ? { gcpProjectId: profile.project } : {}),
    instance: profile.instance,
    ...(database !== undefined ? { database } : {}),
  };
}

/**
 * Narrow whether a coordinate/config object targets local Spanner Omni.
 * Requires explicit `backend === 'omni'`.
 */
export function isOmniConfig(cfg: SpannerCoordsLike | null | undefined): boolean {
  return Boolean(cfg && cfg.backend === 'omni');
}

export function isPostgresConfig(cfg: SpannerCoordsLike | null | undefined): boolean { return Boolean(cfg && cfg.backend === 'postgres'); }

/**
 * Format a human-readable backend label:
 * - Omni: `omni @ localhost:15000`
 * - Cloud: `instance <id>` (or just `<id>` when `bareInstance` is set)
 * Never throws when called from error-reporting paths.
 */
export function formatSpannerBackendLabel(
  cfgOrProfile: SpannerConnectionProfile | SpannerCoordsLike | null | undefined,
  opts?: { bareInstance?: boolean }
): string {
  if (!cfgOrProfile) return 'unknown Spanner backend';
  try {
    const profile = toConnectionProfile(cfgOrProfile);
    if (profile.backend === 'postgres') return formatPostgresBackendLabel(profile.postgresUrl);
    if (profile.backend === 'omni') {
      return `omni @ ${profile.endpoint}`;
    }
    return opts?.bareInstance ? profile.instance : `instance ${profile.instance}`;
  } catch {
    const raw = cfgOrProfile as SpannerCoordsLike;
    if (raw.backend === 'postgres' || raw.postgresUrl) return formatPostgresBackendLabel(raw.postgresUrl ?? '');
    if (raw.backend === 'omni' || raw.endpoint) {
      return `omni @ ${raw.endpoint || DEFAULT_OMNI_ENDPOINT}`;
    }
    const inst = raw.instance || 'unknown';
    return opts?.bareInstance ? inst : `instance ${inst}`;
  }
}

/**
 * Serialize a `SpannerConnectionProfile` for child push workers (`SPANNERCG_PUSHW_PROFILE`).
 */
export function serializePushWorkerProfile(profile: SpannerConnectionProfile): string {
  const validated = toConnectionProfile(profile);
  return JSON.stringify(validated);
}

/**
 * Parse and validate `SPANNERCG_PUSHW_PROFILE` in a forked push worker.
 */
export function parsePushWorkerProfile(raw: string | undefined): SpannerConnectionProfile {
  if (!raw || !raw.trim()) {
    throw new SpannerConfigError('Missing SPANNERCG_PUSHW_PROFILE in push worker environment.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new SpannerConfigError(
      `Malformed SPANNERCG_PUSHW_PROFILE JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new SpannerConfigError('Invalid SPANNERCG_PUSHW_PROFILE payload: expected a JSON object.');
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.backend !== 'cloud' && obj.backend !== 'omni' && obj.backend !== 'postgres') {
    throw new SpannerConfigError(
      `Invalid backend in SPANNERCG_PUSHW_PROFILE: expected "cloud", "omni", or "postgres", got "${String(obj.backend)}".`
    );
  }
  return toConnectionProfile({
    backend: obj.backend,
    project: typeof obj.project === 'string' ? obj.project : undefined,
    instance: typeof obj.instance === 'string' ? obj.instance : undefined,
    endpoint: typeof obj.endpoint === 'string' ? obj.endpoint : undefined,
    postgresUrl: typeof obj.postgresUrl === 'string' ? obj.postgresUrl : undefined,
  });
}

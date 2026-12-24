/**
 * Copyright 2026 Google LLC
 *
 * Use of this source code is governed by an MIT-style
 * license that can be found in the LICENSE file or at
 * https://opensource.org/licenses/MIT.
 */

/**
 * Spanner access preflight for `spannercg init` — answers, BEFORE any config
 * is written or any indexing runs, the three questions that decide the init
 * flow:
 *
 *   1. Can this machine talk to Spanner at all (credentials)?
 *   2. Does the instance exist, and does this account have access to it?
 *   3. Does the target database already exist — and if so, does it already
 *      hold an indexed SpannerCG graph (→ offer ATTACH instead of indexing)?
 *
 * Every failure maps to one actionable guidance string: a permission error
 * names the missing role, a credentials error names the gcloud command. The
 * classification is a pure function (`classifySpannerError`) so it is unit-
 * testable without a network.
 *
 * `SPANNERCG_SKIP_SPANNER_PREFLIGHT=1` bypasses the network checks entirely
 * (CI / tests / air-gapped writes where the user knows better) — the flow
 * then proceeds on trust, exactly as it did before preflight existed.
 */

import type { SpannerBackendConfig } from './spanner-config';
import {
  formatSpannerBackendLabel,
  isOmniConfig,
  toConnectionProfile,
  type SpannerBackendKind,
} from './connection-profile';
import {
  createSpannerClient,
  ensureProfileHealthy,
  recordProfileRpcError,
} from './spanner-client';
import { SpannerStore } from './spanner-store';
import { classifyPostgresPreflightError, postgresAuthErrorHint, preflightPostgres } from '../backends/postgres/postgres-preflight';

export interface SpannerPreflightResult {
  /** Network checks ran (false when skipped via env). */
  checked: boolean;
  ok: boolean;
  instanceExists: boolean;
  databaseExists: boolean;
  /** The existing database carries a SpannerCG graph (schema stamp present). */
  hasGraph: boolean;
  /** Actionable guidance when !ok. */
  error?: string;
}

/** gRPC codes the preflight distinguishes. */
const GRPC = { DEADLINE_EXCEEDED: 4, NOT_FOUND: 5, PERMISSION_DENIED: 7, UNAUTHENTICATED: 16 } as const;

/**
 * Map a Google Cloud auth failure to a one-line, actionable fix — or null if
 * the error isn't an auth problem. Config-free so any call site can use it
 * (the push and the registry-check gate surface these directly, no cfg to
 * hand). Both cases fix with the same command; the wording differs so the
 * user knows whether they're expired or never signed in.
 */
export function authErrorHint(err: unknown): string | null {
  const pgHint = postgresAuthErrorHint(err); if (pgHint) return pgHint;
  const code = (err as { grpcCode?: number; code?: number })?.grpcCode ?? (err as { code?: number })?.code;
  const msg = err instanceof Error ? err.message : String(err);
  // Expired sign-in / org reauth session policy: the OAuth token endpoint
  // returns invalid_grant / invalid_rapt, surfaced by the gRPC auth plugin as
  // "Getting metadata from plugin failed". The client cannot refresh this on
  // its own — it needs an interactive re-login.
  if (/invalid_rapt|invalid_grant|\breauth\b|Getting metadata from plugin failed/i.test(msg)) {
    return 'Your Google Cloud sign-in has expired and needs re-authentication (some organizations require periodic re-login). Run `gcloud auth application-default login`, finish the browser/security-key prompt, then retry.';
  }
  // No credentials configured at all.
  if (code === GRPC.UNAUTHENTICATED || /could not load the default credentials|application default credentials|UNAUTHENTICATED/i.test(msg)) {
    return 'No Google Cloud credentials found. Run `gcloud auth application-default login` (or point GOOGLE_APPLICATION_CREDENTIALS at a service-account key), then retry.';
  }
  return null;
}

/** Pure classification of a Spanner/auth failure into user guidance. */
export function classifySpannerError(
  err: unknown,
  cfg: { backend?: SpannerBackendKind; gcpProjectId?: string; instance: string; database?: string; endpoint?: string }
): string {
  if (cfg.backend === 'postgres') return classifyPostgresPreflightError(err, cfg);
  const isOmni = isOmniConfig(cfg);
  if (!isOmni) {
    const authHint = authErrorHint(err);
    if (authHint) return authHint;
  }
  const code = (err as { code?: number })?.code;
  const msg = err instanceof Error ? err.message : String(err);
  const label = isOmni ? formatSpannerBackendLabel(cfg) : `instance "${cfg.instance}"`;
  const project = cfg.gcpProjectId && !isOmni ? ` in project "${cfg.gcpProjectId}"` : '';
  if (code === GRPC.PERMISSION_DENIED && !isOmni) {
    return `This account cannot access Spanner instance "${cfg.instance}"${project}. Ask an admin for roles/spanner.databaseUser on the instance (attach/read + push), or roles/spanner.databaseAdmin if this machine should also CREATE the database.`;
  }
  if (/ECONNREFUSED|UNAVAILABLE|14 /.test(msg) || code === 14) {
    if (isOmni) {
      return `Could not reach local Spanner Omni (${label}). Make sure the local Spanner Omni Docker container is running (\`docker ps\`; \`docker restart <container>\`).`;
    }
  }
  if (code === GRPC.DEADLINE_EXCEEDED) {
    const common = 'Nothing was corrupted — this update did not land, and the next run picks up where this one left off.';
    return isOmni
      ? `Local Spanner Omni (${label}) stopped responding mid-write (deadline exceeded). ${common} Check that the local Spanner Omni container is healthy (\`docker ps\`, \`docker logs <container>\`), then re-run.`
      : `Spanner stopped responding mid-write (deadline exceeded). ${common} Re-run the command; if it keeps happening, check the instance's health and load in the Cloud Console.`;
  }
  if (code === GRPC.NOT_FOUND) {
    if (isOmni) {
      return `Database "${cfg.database ?? 'default'}" is missing on local Spanner Omni (${label}) — local Omni storage may have been reset if run without a \`-v\` volume; re-run \`spannercg setup\` and \`spannercg index\`.`;
    }
    return `Spanner instance "${cfg.instance}" was not found${project}. Check the instance id (and project id — the client used ${cfg.gcpProjectId ? `"${cfg.gcpProjectId}"` : 'the ADC default project'}).`;
  }
  return `Spanner preflight failed: ${msg}`;
}

/** Run the three checks. Never throws — failures land in `.error`. */
export async function preflightSpanner(cfg: SpannerBackendConfig): Promise<SpannerPreflightResult> {
  const out: SpannerPreflightResult = {
    checked: true,
    ok: false,
    instanceExists: false,
    databaseExists: false,
    hasGraph: false,
  };
  if (cfg.backend === 'postgres') return preflightPostgres(cfg);
  if (process.env.SPANNERCG_SKIP_SPANNER_PREFLIGHT === '1') {
    return { ...out, checked: false, ok: true };
  }

  let profile;
  let client: {
    instance: (i: string) => {
      exists?: () => Promise<[boolean]>;
      database: (d: string) => { exists?: () => Promise<[boolean]> };
    };
    close?: () => void;
  };
  try {
    profile = toConnectionProfile(cfg);
    client = createSpannerClient(profile) as unknown as typeof client;
  } catch (e) {
    out.error = classifySpannerError(e, cfg);
    return out;
  }

  try {
    await ensureProfileHealthy(profile);
    const inst = client.instance(profile.instance);
    const [instanceExists] = inst.exists ? await inst.exists() : [true];
    out.instanceExists = instanceExists;
    if (!instanceExists) {
      out.error = classifySpannerError({ code: GRPC.NOT_FOUND }, cfg);
      return out;
    }
    const db = inst.database(cfg.database);
    const [dbExists] = db.exists ? await db.exists() : [false];
    out.databaseExists = dbExists;
    if (dbExists) {
      // A database exists — is it OURS (an indexed graph) or something else?
      const store = SpannerStore.open(cfg);
      try {
        out.hasGraph = (await store.getMetadata('schema_version')) !== null;
      } catch (e) {
        // Reading metadata from an existing db failed — likely a permissions
        // gap between instance-level list and database-level read.
        out.error = classifySpannerError(e, cfg);
        return out;
      } finally {
        await store.close().catch(() => undefined);
      }
    }
    out.ok = true;
    return out;
  } catch (e) {
    recordProfileRpcError(profile, e);
    out.error = classifySpannerError(e, cfg);
    return out;
  } finally {
    try {
      client.close?.();
    } catch {
      /* best effort */
    }
  }
}

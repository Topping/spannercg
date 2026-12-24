/**
 * Native PostgreSQL Job Ledger (`src/backends/postgres/postgres-job-ledger.ts`).
 *
 * Implements single-writer monotonic `writer_epoch` fencing, server-clock
 * heartbeat expiry, stale lease takeover + planned-file healing, predicated
 * stage transitions, guarded terminal commit point, and 90-day opportunistic
 * terminal job GC (`REQ-PAR-06`, `REQ-AWS-02`, `REQ-SEC-01`, `REQ-SEC-02`):
 *   - Uses explicit `BEGIN ... COMMIT` transactions with
 *     `SELECT ... FOR NO KEY UPDATE` in deterministic `repos -> index_jobs`
 *     lock order so concurrent claims, heartbeats, and transitions serialize
 *     against rival writers while NEVER blocking or being blocked by
 *     `FOR KEY SHARE` foreign-key locks from concurrent `pushFileBundles`
 *     child inserts (`symbol_defs`, `symbol_refs`, `registry_files`).
 *   - Evaluates heartbeat age exclusively via PostgreSQL server clock
 *     (`EXTRACT(EPOCH FROM (clock_timestamp() - heartbeat_at)) * 1000`) so
 *     client clock skew across CI runners can never corrupt lease takeover.
 *   - Zero session-pinned `search_path` or session advisory locks (100% safe
 *     through AWS RDS Proxy and PgBouncer `pool_mode = transaction`).
 */

import * as os from 'node:os';
import { SpannerBackendError } from '../../errors';
import {
  DEFAULT_JOB_TTL_MS,
  type ClaimResult,
  type JobHandle,
  type JobLedger,
} from '../../registry/job-ledger';
import {
  redactPostgresUrl,
  stripNullBytes,
  stripNullBytesNullable,
} from './pg-ident';
import {
  withPgTransaction,
  type PgTransactionClient,
  type Pool,
  type QueryResultRow,
} from './pg-pool';
import {
  asPostgresBackendError,
  chunkRowsByByteBudget,
  resolvePgUnnestByteBudget,
  withPgTransientRetry,
} from './postgres-graph-store';
import type { PublicSurface } from './type-conformance';

export const DEFAULT_PG_JOB_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;
const PLANNED_FILES_ROW_CHUNK = 2_000;
const GC_BATCH_LIMIT = 500;

const TERMINAL_JOB_STATES = new Set(['DONE', 'FAILED', 'ABANDONED']);
const LIVE_HEARTBEAT_STATES = [
  'PENDING',
  'HYDRATING',
  'EXTRACTING',
  'RESOLVING',
  'PUSH_GRAPH',
  'PUSH_REGISTRY',
];
const FAST_FORWARD_STATES = ['PENDING', 'PUSH_GRAPH', 'PUSH_REGISTRY'];

interface PgLockedRepoRow extends QueryResultRow {
  writer_epoch: number;
  active_job_id: string | null;
  head_sha: string | null;
  artifact_policy: string;
}

interface PgActiveJobRow extends QueryResultRow {
  state: string;
  epoch: number;
  age_ms: number | null;
}

interface PgPredicatedRow extends QueryResultRow {
  state: string;
  epoch: number;
  writer_epoch: number;
  artifact_policy: string;
  head_sha: string | null;
}

interface PgPlannedFileEntry {
  seq: number;
  filePath: string;
}

/**
 * Strip embedded NUL bytes and enforce a strict UTF-8 byte ceiling on indexed
 * PostgreSQL registry primary/lookup keys without ever silently truncating keys.
 */
export function validatePgRegistryKey(
  raw: string,
  label: string,
  maxBytes: number
): string {
  const clean = stripNullBytes(raw);
  const byteLen = Buffer.byteLength(clean, 'utf8');
  if (byteLen > maxBytes) {
    throw new SpannerBackendError(
      `PostgreSQL registry ${label} exceeds ${maxBytes}-byte B-tree key limit (${byteLen} UTF-8 bytes).`
    );
  }
  return clean;
}

export function resolvePgJobRetentionMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.SPANNERCG_PG_JOB_RETENTION_MS?.trim();
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.trunc(parsed);
    }
  }
  return DEFAULT_PG_JOB_RETENTION_MS;
}

export class PostgresJobLedger implements PublicSurface<JobLedger> {
  private readonly ttlMs: number;

  constructor(
    private readonly pool: Pool,
    readonly schemaName: string,
    private readonly quotedSchema: string,
    ttlMs?: number
  ) {
    if (ttlMs !== undefined) {
      this.ttlMs = Number.isFinite(ttlMs) && ttlMs > 0 ? Math.max(1, Math.trunc(ttlMs)) : DEFAULT_JOB_TTL_MS;
    } else {
      const envVal = Number(process.env.SPANNERCG_JOB_TTL_MS ?? DEFAULT_JOB_TTL_MS);
      this.ttlMs = Math.max(
        5_000,
        Number.isFinite(envVal) ? Math.trunc(envVal) : DEFAULT_JOB_TTL_MS
      );
    }
  }

  /**
   * Return a lightweight ledger view bound to `ttlMs` (honoring explicit
   * positive sub-second TTLs) so `new JobLedger(store, customTtl)` forwards
   * caller-configured lease durations without mutating shared store state.
   */
  withTtl(ttlMs: number): PostgresJobLedger {
    const normalized =
      Number.isFinite(ttlMs) && ttlMs > 0 ? Math.max(1, Math.trunc(ttlMs)) : this.ttlMs;
    if (normalized === this.ttlMs) return this;
    return new PostgresJobLedger(this.pool, this.schemaName, this.quotedSchema, normalized);
  }

  private async nextEventSeq(
    tx: PgTransactionClient,
    repoId: string,
    jobId: string
  ): Promise<number> {
    const res = await tx.query<{ m: number }>(
      `SELECT COALESCE(MAX(seq), 0) AS m
       FROM ${this.quotedSchema}.job_events
       WHERE repo_id = $1 AND job_id = $2`,
      [repoId, jobId]
    );
    return Number(res.rows[0]?.m ?? 0) + 1;
  }

  private async predicated(
    handle: JobHandle,
    expectState: string | string[],
    mutate: (tx: PgTransactionClient, row: PgPredicatedRow) => Promise<void>
  ): Promise<boolean> {
    const expected = Array.isArray(expectState) ? expectState : [expectState];
    const cleanRepoId = validatePgRegistryKey(handle.repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(handle.jobId, 'job_id', 400);

    try {
      return await withPgTransientRetry(() =>
        withPgTransaction(this.pool, async (tx) => {
          const res = await tx.query<PgPredicatedRow>(
            `SELECT j.state AS state,
                    j.epoch AS epoch,
                    r.writer_epoch AS writer_epoch,
                    r.artifact_policy AS artifact_policy,
                    r.head_sha AS head_sha
             FROM ${this.quotedSchema}.repos r
             JOIN ${this.quotedSchema}.index_jobs j ON j.repo_id = r.repo_id
             WHERE r.repo_id = $1 AND j.job_id = $2
             FOR NO KEY UPDATE OF r, j`,
            [cleanRepoId, cleanJobId]
          );
          const row = res.rows[0];
          if (
            !row ||
            Number(row.epoch) !== handle.epoch ||
            Number(row.writer_epoch) !== handle.epoch ||
            !expected.includes(row.state)
          ) {
            return false;
          }
          await mutate(tx, row);
          return true;
        })
      );
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async claim(opts: {
    repoId: string;
    jobId: string;
    kind: 'index' | 'sync';
    targetSha: string | null;
    artifactCarried: boolean;
    artifactUri?: string;
    corpusHash?: string;
  }): Promise<ClaimResult> {
    const cleanRepoId = validatePgRegistryKey(opts.repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(opts.jobId, 'job_id', 400);
    const cleanKind = stripNullBytes(opts.kind);
    const cleanTargetSha = opts.targetSha ? stripNullBytes(opts.targetSha) : '';
    const cleanCorpusHash = stripNullBytesNullable(opts.corpusHash);
    const cleanArtifactUri = opts.artifactUri
      ? redactPostgresUrl(stripNullBytes(opts.artifactUri))
      : null;
    const workerLabel = stripNullBytes(`${os.hostname()}:pid${process.pid}`);
    const ttlMs = this.ttlMs;
    const retentionMs = resolvePgJobRetentionMs();
    let unregisteredErr: Error | null = null;

    try {
      return await withPgTransientRetry(() =>
        withPgTransaction(this.pool, async (tx) => {
          const repoRes = await tx.query<PgLockedRepoRow>(
            `SELECT writer_epoch, active_job_id, head_sha, artifact_policy
             FROM ${this.quotedSchema}.repos
             WHERE repo_id = $1
             FOR NO KEY UPDATE`,
            [cleanRepoId]
          );
          const repo = repoRes.rows[0];
          if (!repo) {
            unregisteredErr = new Error(
              `repo '${cleanRepoId}' is not registered (ensureRepo first)`
            );
            throw unregisteredErr;
          }

          if (repo.artifact_policy === 'required' && !opts.artifactCarried) {
            return { claimed: false, reason: 'artifact-required' };
          }

          let plannedHeal: string[] = [];
          if (repo.active_job_id) {
            const activeJobId = repo.active_job_id;
            const jobRes = await tx.query<PgActiveJobRow>(
              `SELECT state,
                      epoch,
                      CASE
                        WHEN heartbeat_at IS NULL THEN NULL
                        ELSE FLOOR(EXTRACT(EPOCH FROM (clock_timestamp() - heartbeat_at)) * 1000)::bigint
                      END AS age_ms
               FROM ${this.quotedSchema}.index_jobs
               WHERE repo_id = $1 AND job_id = $2
               FOR NO KEY UPDATE`,
              [cleanRepoId, activeJobId]
            );
            const active = jobRes.rows[0];
            const terminal = !active || TERMINAL_JOB_STATES.has(active.state);
            if (!terminal) {
              const fresh = active.age_ms !== null && Number(active.age_ms) < ttlMs;
              if (fresh) {
                if (activeJobId === cleanJobId) {
                  return {
                    claimed: true,
                    adopted: true,
                    plannedHeal: [],
                    handle: {
                      repoId: opts.repoId,
                      jobId: opts.jobId,
                      epoch: Number(active.epoch),
                      ttlMs,
                    },
                  };
                }
                return { claimed: false, reason: 'writer-active' };
              }

              // Stale active lease: collect planned files in seq order and mark ABANDONED.
              const planRes = await tx.query<{ file_path: string }>(
                `SELECT file_path
                 FROM ${this.quotedSchema}.job_planned_files
                 WHERE repo_id = $1 AND job_id = $2
                 ORDER BY seq ASC`,
                [cleanRepoId, activeJobId]
              );
              plannedHeal = planRes.rows.map((r) => r.file_path);

              await tx.query(
                `UPDATE ${this.quotedSchema}.index_jobs
                 SET state = 'ABANDONED',
                     finished_at = clock_timestamp()
                 WHERE repo_id = $1 AND job_id = $2`,
                [cleanRepoId, activeJobId]
              );

              const abandonSeq = await this.nextEventSeq(tx, cleanRepoId, activeJobId);
              await tx.query(
                `INSERT INTO ${this.quotedSchema}.job_events (
                   repo_id, job_id, seq, at_time, from_state, to_state, detail
                 )
                 VALUES ($1, $2, $3, clock_timestamp(), $4, 'ABANDONED', $5)`,
                [
                  cleanRepoId,
                  activeJobId,
                  abandonSeq,
                  active.state,
                  `takeover by ${cleanJobId} (heartbeat age ${String(active.age_ms)}ms > ttl ${ttlMs}ms)`,
                ]
              );
            }
          }

          // Opportunistic 90-day GC of terminal index_jobs (cascades job_planned_files & job_events).
          await tx.query(
            `WITH expired AS (
               SELECT job_id
               FROM ${this.quotedSchema}.index_jobs
               WHERE repo_id = $1
                 AND created_at < clock_timestamp() - ($2::bigint * INTERVAL '1 millisecond')
                 AND state IN ('DONE', 'FAILED', 'ABANDONED')
               ORDER BY created_at ASC, job_id ASC
               LIMIT $3::int
             )
             DELETE FROM ${this.quotedSchema}.index_jobs j
             USING expired e
             WHERE j.repo_id = $1 AND j.job_id = e.job_id`,
            [cleanRepoId, retentionMs, GC_BATCH_LIMIT]
          );

          const epoch = Number(repo.writer_epoch) + 1;

          // Plain INSERT (no upsert, no deleting prior audit trail): reusing an
          // already-completed/abandoned jobId raises SQLSTATE 23505 -> gRPC 6
          // (ALREADY_EXISTS), matching upstream JobLedger.claim() and preserving
          // prior job_events / job_planned_files history intact.
          await tx.query(
            `INSERT INTO ${this.quotedSchema}.index_jobs (
               repo_id, job_id, epoch, kind, target_sha, corpus_hash,
               state, stage_detail, artifact_uri, error_stage, error_message,
               log_uri, worker, heartbeat_at, created_at, finished_at
             )
             VALUES (
               $1, $2, $3, $4, $5, $6,
               'PENDING', NULL, $7, NULL, NULL,
               NULL, $8, clock_timestamp(), clock_timestamp(), NULL
             )`,
            [
              cleanRepoId,
              cleanJobId,
              epoch,
              cleanKind,
              cleanTargetSha,
              cleanCorpusHash,
              cleanArtifactUri,
              workerLabel,
            ]
          );

          await tx.query(
            `INSERT INTO ${this.quotedSchema}.job_events (
               repo_id, job_id, seq, at_time, from_state, to_state, detail
             )
             VALUES ($1, $2, 1, clock_timestamp(), NULL, 'PENDING', $3)`,
            [cleanRepoId, cleanJobId, cleanKind]
          );

          await tx.query(
            `UPDATE ${this.quotedSchema}.repos
             SET writer_epoch = $2,
                 active_job_id = $3,
                 updated_at = clock_timestamp()
             WHERE repo_id = $1`,
            [cleanRepoId, epoch, cleanJobId]
          );

          return {
            claimed: true,
            adopted: false,
            plannedHeal,
            handle: {
              repoId: opts.repoId,
              jobId: opts.jobId,
              epoch,
              ttlMs,
            },
          };
        })
      );
    } catch (err) {
      if (unregisteredErr) throw unregisteredErr;
      throw asPostgresBackendError(err);
    }
  }

  async fastForwardEpoch(handle: JobHandle, toEpoch: number): Promise<boolean> {
    if (toEpoch <= handle.epoch) return true;
    const cleanRepoId = validatePgRegistryKey(handle.repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(handle.jobId, 'job_id', 400);
    const targetEpoch = Math.trunc(toEpoch);
    const priorEpoch = handle.epoch;

    const ok = await this.predicated(handle, FAST_FORWARD_STATES, async (tx, row) => {
      await tx.query(
        `UPDATE ${this.quotedSchema}.index_jobs
         SET epoch = $3
         WHERE repo_id = $1 AND job_id = $2`,
        [cleanRepoId, cleanJobId, targetEpoch]
      );
      await tx.query(
        `UPDATE ${this.quotedSchema}.repos
         SET writer_epoch = $2,
             updated_at = clock_timestamp()
         WHERE repo_id = $1`,
        [cleanRepoId, targetEpoch]
      );
      const seq = await this.nextEventSeq(tx, cleanRepoId, cleanJobId);
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.job_events (
           repo_id, job_id, seq, at_time, from_state, to_state, detail
         )
         VALUES ($1, $2, $3, clock_timestamp(), $4, $4, $5)`,
        [
          cleanRepoId,
          cleanJobId,
          seq,
          row.state,
          `epoch fast-forward ${priorEpoch} → ${targetEpoch} over a stale graph fence`,
        ]
      );
    });
    if (ok) handle.epoch = targetEpoch;
    return ok;
  }

  async transition(
    handle: JobHandle,
    from: string | string[],
    to: string,
    detail?: string
  ): Promise<boolean> {
    const cleanRepoId = validatePgRegistryKey(handle.repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(handle.jobId, 'job_id', 400);
    const cleanTo = stripNullBytes(to);
    const cleanDetail = detail !== undefined ? redactPostgresUrl(stripNullBytes(detail)) : null;

    return this.predicated(handle, from, async (tx, row) => {
      await tx.query(
        `UPDATE ${this.quotedSchema}.index_jobs
         SET state = $3
         WHERE repo_id = $1 AND job_id = $2`,
        [cleanRepoId, cleanJobId, cleanTo]
      );
      const seq = await this.nextEventSeq(tx, cleanRepoId, cleanJobId);
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.job_events (
           repo_id, job_id, seq, at_time, from_state, to_state, detail
         )
         VALUES ($1, $2, $3, clock_timestamp(), $4, $5, $6)`,
        [cleanRepoId, cleanJobId, seq, row.state, cleanTo, cleanDetail]
      );
    });
  }

  async heartbeat(handle: JobHandle): Promise<boolean> {
    const cleanRepoId = validatePgRegistryKey(handle.repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(handle.jobId, 'job_id', 400);

    return this.predicated(handle, LIVE_HEARTBEAT_STATES, async (tx) => {
      await tx.query(
        `UPDATE ${this.quotedSchema}.index_jobs
         SET heartbeat_at = clock_timestamp()
         WHERE repo_id = $1 AND job_id = $2`,
        [cleanRepoId, cleanJobId]
      );
    });
  }

  async persistPlannedFiles(handle: JobHandle, paths: string[]): Promise<boolean> {
    if (paths.length === 0) return true;

    const cleanRepoId = validatePgRegistryKey(handle.repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(handle.jobId, 'job_id', 400);
    // `job_planned_files.file_path` is NOT in any B-tree index (PK is `(repo_id, job_id, seq)`):
    // strip NUL bytes ONLY and never truncate path length so takeover healing (`localByPath.has(p)`)
    // matches arbitrarily long paths byte-for-byte.
    const entries: PgPlannedFileEntry[] = paths.map((p, idx) => ({
      seq: idx,
      filePath: stripNullBytes(p),
    }));
    const byteBudget = resolvePgUnnestByteBudget();
    const chunks = chunkRowsByByteBudget(
      entries,
      PLANNED_FILES_ROW_CHUNK,
      byteBudget,
      (e) => 32 + Buffer.byteLength(e.filePath, 'utf8')
    );

    try {
      for (const chunk of chunks) {
        const ok = await withPgTransientRetry(() =>
          withPgTransaction(this.pool, async (tx) => {
            const checkRes = await tx.query<{ epoch: number; writer_epoch: number }>(
              `SELECT j.epoch AS epoch,
                      r.writer_epoch AS writer_epoch
               FROM ${this.quotedSchema}.repos r
               JOIN ${this.quotedSchema}.index_jobs j ON j.repo_id = r.repo_id
               WHERE r.repo_id = $1 AND j.job_id = $2
               FOR NO KEY UPDATE OF r, j`,
              [cleanRepoId, cleanJobId]
            );
            const row = checkRes.rows[0];
            if (
              !row ||
              Number(row.epoch) !== handle.epoch ||
              Number(row.writer_epoch) !== handle.epoch
            ) {
              return false;
            }

            const seqs = chunk.map((e) => e.seq);
            const filePaths = chunk.map((e) => e.filePath);
            await tx.query(
              `INSERT INTO ${this.quotedSchema}.job_planned_files (
                 repo_id, job_id, seq, file_path
               )
               SELECT $1::text, $2::text, u.seq, u.file_path
               FROM unnest($3::bigint[], $4::text[]) AS u(seq, file_path)
               ON CONFLICT (repo_id, job_id, seq) DO UPDATE SET
                 file_path = EXCLUDED.file_path`,
              [cleanRepoId, cleanJobId, seqs, filePaths]
            );
            return true;
          })
        );
        if (!ok) return false;
      }
      return true;
    } catch (err) {
      throw asPostgresBackendError(err);
    }
  }

  async fail(
    handle: JobHandle,
    info: { stage: string; message: string; logUri?: string }
  ): Promise<boolean> {
    const cleanRepoId = validatePgRegistryKey(handle.repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(handle.jobId, 'job_id', 400);
    const cleanStage = stripNullBytes(info.stage);
    const cleanMessage = redactPostgresUrl(stripNullBytes(info.message)).slice(0, 16_384);
    const cleanLogUri = info.logUri ? redactPostgresUrl(stripNullBytes(info.logUri)) : null;

    return this.predicated(handle, LIVE_HEARTBEAT_STATES, async (tx, row) => {
      await tx.query(
        `UPDATE ${this.quotedSchema}.index_jobs
         SET state = 'FAILED',
             error_stage = $3,
             error_message = $4,
             log_uri = $5,
             finished_at = clock_timestamp()
         WHERE repo_id = $1 AND job_id = $2`,
        [cleanRepoId, cleanJobId, cleanStage, cleanMessage, cleanLogUri]
      );
      const seq = await this.nextEventSeq(tx, cleanRepoId, cleanJobId);
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.job_events (
           repo_id, job_id, seq, at_time, from_state, to_state, detail
         )
         VALUES ($1, $2, $3, clock_timestamp(), $4, 'FAILED', $5)`,
        [cleanRepoId, cleanJobId, seq, row.state, cleanStage]
      );
      await tx.query(
        `UPDATE ${this.quotedSchema}.repos
         SET active_job_id = NULL,
             updated_at = clock_timestamp()
         WHERE repo_id = $1`,
        [cleanRepoId]
      );
    });
  }

  async commitPoint(
    handle: JobHandle,
    opts: { targetSha: string | null; artifactCarried: boolean }
  ): Promise<boolean> {
    const cleanRepoId = validatePgRegistryKey(handle.repoId, 'repo_id', 400);
    const cleanJobId = validatePgRegistryKey(handle.jobId, 'job_id', 400);
    const cleanTargetSha = opts.targetSha ? stripNullBytes(opts.targetSha) : null;

    return this.predicated(handle, 'PUSH_REGISTRY', async (tx, row) => {
      const nextHeadSha = cleanTargetSha || row.head_sha;
      const nextArtifactPolicy =
        opts.artifactCarried && row.artifact_policy === 'optional'
          ? 'required'
          : row.artifact_policy;

      await tx.query(
        `UPDATE ${this.quotedSchema}.repos
         SET active_job_id = NULL,
             head_sha = $2,
             artifact_policy = $3,
             updated_at = clock_timestamp()
         WHERE repo_id = $1`,
        [cleanRepoId, nextHeadSha, nextArtifactPolicy]
      );
      await tx.query(
        `UPDATE ${this.quotedSchema}.index_jobs
         SET state = 'DONE',
             finished_at = clock_timestamp()
         WHERE repo_id = $1 AND job_id = $2`,
        [cleanRepoId, cleanJobId]
      );
      const seq = await this.nextEventSeq(tx, cleanRepoId, cleanJobId);
      await tx.query(
        `INSERT INTO ${this.quotedSchema}.job_events (
           repo_id, job_id, seq, at_time, from_state, to_state, detail
         )
         VALUES ($1, $2, $3, clock_timestamp(), $4, 'DONE', $5)`,
        [cleanRepoId, cleanJobId, seq, row.state, cleanTargetSha]
      );
    });
  }
}

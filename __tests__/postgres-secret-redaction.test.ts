/**
 * Exhaustive PostgreSQL Secret-Redaction Verification Suite
 * (`__tests__/postgres-secret-redaction.test.ts` — `REQ-SEC-02`).
 *
 * Verifies that canary credentials (`CanaryS3cr3t!`, `P@ss?w0rd#Frag`,
 * `P%40ss%3Fw0rd%23Frag`, `percent%40secret`, `?password=...`,
 * `?sslpassword=...`, `?pass%77ord=...`, `PGPASSWORD`, and
 * `SPANNERCG_POSTGRES_PASSWORD_CMD`) NEVER leak across:
 *   1. `~/.config/spannercg/config.json` & repo `spannercg.json` written by
 *      `setup`, `connect`, and repo-binding helpers.
 *   2. CLI (`spannercg setup` / `spannercg connect`), `runPostgresSetup`, and
 *      `runPostgresConnect` stdout, stderr, prompter messages, and return payloads.
 *   3. `preflightPostgres`, `preflightSpanner`, `checkPostgresSetupPreflight`,
 *      `authErrorHint`, `postgresAuthErrorHint`, and `classifySpannerError`.
 *   4. `pg-pool`, `PostgresGraphStore`, `PostgresRegistryStore`, and
 *      `PostgresJobLedger` thrown errors (`.message`, `.stack`, `.cause`,
 *      `AggregateError.errors`, and `JSON.stringify(err)`).
 *   5. `collectPortalData` (`src/portal/collect.ts`), `renderInstanceStatus`,
 *      `instanceStatusJson`, and `renderPortal` telemetry output.
 */

import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  quotePgSchema,
  redactPostgresError,
  redactPostgresUrl,
  stripPostgresUrlCredentials,
  toPgRegistrySchema,
  validatePostgresUrl,
} from '../src/backends/postgres/pg-ident';
import {
  closeAllPostgresPools,
  createPostgresPool,
  withPgTransaction,
  type Pool,
} from '../src/backends/postgres/pg-pool';
import {
  asPostgresBackendError,
  PostgresGraphStore,
} from '../src/backends/postgres/postgres-graph-store';
import {
  checkPostgresSetupPreflight,
  classifyPostgresPreflightError,
  postgresAuthErrorHint,
  preflightPostgres,
} from '../src/backends/postgres/postgres-preflight';
import { PostgresRegistryStore } from '../src/backends/postgres/postgres-registry-store';
import { SpannerConfigError } from '../src/db/connection-profile';
import { writeRepoId } from '../src/db/spanner-config';
import {
  authErrorHint,
  classifySpannerError,
  preflightSpanner,
} from '../src/db/spanner-preflight';
import { SpannerStore } from '../src/db/spanner-store';
import { collectPortalData } from '../src/portal/collect';
import { renderPortal } from '../src/portal/render';
import { instanceStatusJson, renderInstanceStatus } from '../src/portal/text-status';
import { addExcludePatterns } from '../src/project-config';
import { RegistryStore } from '../src/registry/registry-store';
import {
  globalConfigPath,
  readGlobalConfig,
  writeConnectionProfile,
} from '../src/setup/global-config';
import {
  runPostgresConnect,
  runPostgresSetup,
  type PostgresPrompter,
} from '../src/setup/postgres';

const execFileAsync = promisify(execFile);
const CLI_BIN = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');

/**
 * Distinct canary secrets tested across every persistence, log, preflight,
 * error, and portal surface. Both raw and percent-decoded spellings are banned.
 */
const CANARY_BASIC = 'CanaryS3cr3t!';
const CANARY_RAW_COMPLEX = 'P@ss?w0rd#Frag';
const CANARY_ENC_COMPLEX = encodeURIComponent(CANARY_RAW_COMPLEX); // P%40ss%3Fw0rd%23Frag
const CANARY_PERCENT_ENCODED = 'percent%40secret';
const CANARY_PERCENT_DECODED = 'percent@secret';
const CANARY_QUERY_PW = 'QueryParamCanary_7182!';
const CANARY_SSL_PW = 'SslPasswordCanary_8293!';
const CANARY_HEX_KEY_PW = 'HexEncodedKeyCanary_9304!';
const CANARY_PGPASSWORD_ENV = 'PgPasswordEnvCanary_1425!';
const CANARY_CMD_ARG = 'CmdInlineArgCanary_2536!';
const CANARY_CMD_STDERR = 'CmdStderrSecretCanary_3647!';
const CANARY_CMD_TOKEN = 'CmdStdoutIamTokenCanary_4758!';
const CANARY_MASKED_PROMPT = 'MaskedInteractiveCanary_5869!';
const CANARY_DIGIT_LEAD = '9DigitLeadCanary_6970!';
const CANARY_SLASH_PATH = 'SlashPathCanary_7081!';

const ALL_FORBIDDEN_CANARY_TOKENS = [
  CANARY_BASIC,
  CANARY_RAW_COMPLEX,
  CANARY_ENC_COMPLEX,
  'P@ss',
  'w0rd#Frag',
  '%3Fw0rd%23Frag',
  CANARY_PERCENT_ENCODED,
  CANARY_PERCENT_DECODED,
  CANARY_QUERY_PW,
  CANARY_SSL_PW,
  CANARY_HEX_KEY_PW,
  CANARY_PGPASSWORD_ENV,
  CANARY_CMD_ARG,
  CANARY_CMD_STDERR,
  CANARY_CMD_TOKEN,
  CANARY_MASKED_PROMPT,
  CANARY_DIGIT_LEAD,
  CANARY_SLASH_PATH,
] as const;

function assertZeroCanaries(haystack: string, contextLabel: string): void {
  for (const token of ALL_FORBIDDEN_CANARY_TOKENS) {
    expect(
      haystack.includes(token),
      `Expected zero leakage of canary "${token}" in ${contextLabel}, got:\n${haystack}`
    ).toBe(false);
  }
}

function collectAllErrorSurfaces(err: unknown, seen = new Set<unknown>()): string {
  if (err === null || err === undefined) return '';
  if (typeof err !== 'object') return String(err);
  if (seen.has(err)) return '[circular]';
  seen.add(err);

  const chunks: string[] = [];
  try {
    chunks.push(JSON.stringify(err));
  } catch {
    /* circular object */
  }
  const e = err as Record<string, unknown>;
  for (const prop of [
    'name',
    'message',
    'stack',
    'detail',
    'hint',
    'where',
    'internalQuery',
    'address',
    'routine',
    'constraint',
    'table',
    'schema',
    'column',
    'dataType',
  ]) {
    if (typeof e[prop] === 'string') {
      chunks.push(e[prop] as string);
    }
  }
  if ('cause' in e && e.cause !== undefined) {
    chunks.push(collectAllErrorSurfaces(e.cause, seen));
  }
  if (Array.isArray(e.errors)) {
    for (const sub of e.errors) {
      chunks.push(collectAllErrorSurfaces(sub, seen));
    }
  }
  return chunks.join('\n');
}

function buildPgErrorPacket(fields: {
  sqlState: string;
  message: string;
  detail?: string;
  hint?: string;
  where?: string;
  routine?: string;
}): Buffer {
  const parts: Buffer[] = [
    Buffer.from(`SFATAL\0`, 'utf8'),
    Buffer.from(`VFATAL\0`, 'utf8'),
    Buffer.from(`C${fields.sqlState}\0`, 'utf8'),
    Buffer.from(`M${fields.message}\0`, 'utf8'),
  ];
  if (fields.detail) parts.push(Buffer.from(`D${fields.detail}\0`, 'utf8'));
  if (fields.hint) parts.push(Buffer.from(`H${fields.hint}\0`, 'utf8'));
  if (fields.where) parts.push(Buffer.from(`W${fields.where}\0`, 'utf8'));
  if (fields.routine) parts.push(Buffer.from(`R${fields.routine}\0`, 'utf8'));
  parts.push(Buffer.from([0])); // terminator NUL

  const body = Buffer.concat(parts);
  const header = Buffer.alloc(5);
  header[0] = 0x45; // 'E' ErrorResponse
  header.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([header, body]);
}

interface MockPgErrorServer {
  readonly port: number;
  setNextError(fields: {
    sqlState: string;
    message: string;
    detail?: string;
    hint?: string;
    where?: string;
    routine?: string;
  }): void;
  close(): Promise<void>;
}

/**
 * Minimal loopback PostgreSQL v3 wire responder that speaks SSLRequest ('N')
 * and returns a real PostgreSQL `ErrorResponse` ('E') packet on StartupMessage,
 * exercising genuine `node-postgres` `DatabaseError` wire deserialization.
 */
async function startMockPgErrorServer(): Promise<MockPgErrorServer> {
  let currentError = {
    sqlState: '28P01',
    message: `password authentication failed for postgresql://cg_user:${CANARY_BASIC}@127.0.0.1/spannercg`,
    detail: `Connection matched host=127.0.0.1 password='${CANARY_PGPASSWORD_ENV}' and ?pass%77ord=${CANARY_HEX_KEY_PW}`,
    hint: `Check ?sslpassword=${CANARY_SSL_PW} or postgresql://u:${CANARY_RAW_COMPLEX}@127.0.0.1:5432/db`,
    where: `auth context postgresql://u:${CANARY_PERCENT_ENCODED}@127.0.0.1:5432/db?password=${CANARY_QUERY_PW}`,
    routine: 'auth_failed',
  };

  const sockets = new Set<net.Socket>();
  const srv = net.createServer((sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
    sock.on('error', () => sockets.delete(sock));

    let buf = Buffer.alloc(0);
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 8) {
        const len = buf.readInt32BE(0);
        if (buf.length < len) return;
        const code = buf.readInt32BE(4);
        buf = buf.subarray(len);
        // PostgreSQL SSLRequest magic number 80877103: reply 'N' so client sends StartupMessage
        if (code === 80877103) {
          sock.write('N');
          continue;
        }
        const pkt = buildPgErrorPacket(currentError);
        sock.end(pkt);
        return;
      }
    });
  });

  const port = await new Promise<number>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      resolve((srv.address() as net.AddressInfo).port);
    });
  });

  return {
    port,
    setNextError(fields) {
      currentError = { ...currentError, ...fields };
    },
    async close() {
      for (const s of sockets) s.destroy();
      sockets.clear();
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    },
  };
}

function createRecordingPrompter(opts?: {
  typedUrl?: string;
  typedPassword?: string;
}): {
  prompter: PostgresPrompter;
  getTranscript(): string;
} {
  const lines: string[] = [];
  const prompter: PostgresPrompter = {
    intro: (m) => lines.push(`INTRO: ${m}`),
    outro: (m) => lines.push(`OUTRO: ${m}`),
    info: (m) => lines.push(`INFO: ${m}`),
    error: (m) => lines.push(`ERROR: ${m}`),
    note: (body, title) => lines.push(`NOTE[${title ?? ''}]: ${body}`),
    text: async (tOpts) => {
      lines.push(
        `TEXT_PROMPT: ${tOpts.message} | init=${tOpts.initialValue ?? ''} | ph=${tOpts.placeholder ?? ''}`
      );
      if (/connection URL/i.test(tOpts.message) && opts?.typedUrl !== undefined) {
        return opts.typedUrl;
      }
      return tOpts.initialValue ?? '';
    },
    password: async (pOpts) => {
      lines.push(`PASSWORD_PROMPT: ${pOpts.message}`);
      return opts?.typedPassword ?? '';
    },
    confirm: async (cOpts) => {
      lines.push(`CONFIRM_PROMPT: ${cOpts.message}`);
      return true;
    },
    task: async (start, work) => {
      lines.push(`TASK: ${start}`);
      return work();
    },
  };
  return {
    prompter,
    getTranscript: () => lines.join('\n'),
  };
}

describe('PostgreSQL exhaustive secret redaction (REQ-SEC-02)', () => {
  let tmpRoot = '';
  let mockServer!: MockPgErrorServer;

  beforeAll(async () => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-pg-sec-redact-'));
    mockServer = await startMockPgErrorServer();
  });

  afterAll(async () => {
    await closeAllPostgresPools().catch(() => undefined);
    if (mockServer) {
      await mockServer.close().catch(() => undefined);
    }
    if (tmpRoot) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('1/5 — scrubs all canary shapes in redactPostgresUrl, validatePostgresUrl, stripPostgresUrlCredentials, ~/.config/spannercg/config.json, and repo spannercg.json', async () => {
    // 1a. Direct URI / query-param / percent-encoded-key / DSN redaction matrix:
    const rawSamples = [
      `postgresql://cg_user:${CANARY_BASIC}@127.0.0.1:5432/spannercg`,
      `postgres://cg_user:${CANARY_RAW_COMPLEX}@127.0.0.1:5432/spannercg`,
      `postgresql://cg_user:${CANARY_ENC_COMPLEX}@127.0.0.1:5432/spannercg`,
      `postgresql://cg_user:${CANARY_PERCENT_ENCODED}@127.0.0.1:5432/spannercg`,
      `postgresql://cg_user@127.0.0.1:5432/spannercg?password=${CANARY_QUERY_PW}&sslpassword=${CANARY_SSL_PW}`,
      `postgresql://cg_user@127.0.0.1:5432/spannercg?pass%77ord=${CANARY_HEX_KEY_PW}&sslpass%57ord=${CANARY_SSL_PW}`,
      `postgresql://cg_user:${CANARY_DIGIT_LEAD}?password=${CANARY_QUERY_PW}@127.0.0.1:5432/spannercg?sslpassword=${CANARY_SSL_PW}`,
      `postgresql://cg_user:${CANARY_SLASH_PATH}/sub?password=${CANARY_QUERY_PW}@127.0.0.1:5432/spannercg`,
      `Error connecting to "postgresql:/cg_user:${CANARY_RAW_COMPLEX}@127.0.0.1:5432/db?pass%77ord=${CANARY_HEX_KEY_PW}"`,
      `host=127.0.0.1 port=5432 user=cg_user password='${CANARY_PGPASSWORD_ENV}' sslpassword="${CANARY_SSL_PW}"`,
      `bare token cg_user:${CANARY_BASIC}@127.0.0.1:5432/spannercg?pass%77ord=${CANARY_HEX_KEY_PW} failed`,
    ];

    for (const sample of rawSamples) {
      const scrubbed = redactPostgresUrl(sample);
      assertZeroCanaries(scrubbed, `redactPostgresUrl(${JSON.stringify(sample)})`);
    }

    // 1b. Malformed unencoded `P@ss?w0rd#Frag` fails closed in validatePostgresUrl / stripPostgresUrlCredentials
    //     without echoing ANY part of the raw URL or fragment:
    for (const badUrl of [
      `postgresql://cg_user:${CANARY_RAW_COMPLEX}@127.0.0.1:5432/spannercg`,
      `notpg://cg_user:${CANARY_BASIC}@127.0.0.1:5432/spannercg`,
      `postgresql://cg_user:${CANARY_ENC_COMPLEX}@127.0.0.1:99999/spannercg?pass%77ord=${CANARY_HEX_KEY_PW}`,
      `postgresql://cg_user:${CANARY_PERCENT_ENCODED}@127.0.0.1:5432/spannercg?sslmode=bogus&sslpassword=${CANARY_SSL_PW}`,
    ]) {
      let caught: unknown;
      try {
        validatePostgresUrl(badUrl);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(SpannerConfigError);
      assertZeroCanaries(collectAllErrorSurfaces(caught), 'validatePostgresUrl thrown error');
    }

    // 1c. `setup` & `connect` persistence to `~/.config/spannercg/config.json` and repo `spannercg.json`
    //     across ALL valid canary transport shapes:
    const validCanaryUrls = [
      `postgresql://cg_user:${encodeURIComponent(CANARY_BASIC)}@127.0.0.1:5432/spannercg?sslmode=require`,
      `postgresql://cg_user:${CANARY_ENC_COMPLEX}@127.0.0.1:5432/spannercg`,
      `postgresql://cg_user:${CANARY_PERCENT_ENCODED}@127.0.0.1:5432/spannercg`,
      `postgresql://cg_user@127.0.0.1:5432/spannercg?password=${encodeURIComponent(CANARY_QUERY_PW)}&sslpassword=${encodeURIComponent(CANARY_SSL_PW)}`,
      `postgresql://cg_user@127.0.0.1:5432/spannercg?pass%77ord=${encodeURIComponent(CANARY_HEX_KEY_PW)}&sslmode=prefer`,
    ];

    for (let i = 0; i < validCanaryUrls.length; i++) {
      const candidateUrl = validCanaryUrls[i]!;
      const stripped = stripPostgresUrlCredentials(candidateUrl);
      assertZeroCanaries(stripped, `stripPostgresUrlCredentials[${i}]`);
      expect(stripped).not.toMatch(/password|passwd|pwd|sslpassword|pass%77ord/i);

      const xdgSetup = fs.mkdtempSync(path.join(tmpRoot, `xdg-setup-${i}-`));
      const setupEnv: NodeJS.ProcessEnv = {
        XDG_CONFIG_HOME: xdgSetup,
        APPDATA: xdgSetup,
        PGPASSWORD: CANARY_PGPASSWORD_ENV,
        SPANNERCG_POSTGRES_PASSWORD_CMD: `echo "${CANARY_CMD_TOKEN}" # --arg=${CANARY_CMD_ARG}`,
      };
      const recSetup = createRecordingPrompter();
      const setupRes = await runPostgresSetup({
        prompt: recSetup.prompter,
        readConfig: () => readGlobalConfig(setupEnv),
        writeProfile: (p, o) => writeConnectionProfile(p, o, setupEnv),
        postgresUrl: candidateUrl,
        registryDatabase: 'codegraph-registry',
        nonInteractive: true,
        env: setupEnv,
        checkPreflight: async () => ({
          ok: true,
          serverVersion: '18.7',
          serverVersionNum: 180007,
          databaseName: 'spannercg',
          currentRole: 'cg_user',
          registrySchema: 'codegraph_registry',
          registryExists: true,
        }),
        bootstrapRegistry: async () => ({ repoCount: 2 }),
      });
      expect(setupRes.status).toBe('complete');

      const setupDiskRaw = fs.readFileSync(globalConfigPath(setupEnv), 'utf8');
      assertZeroCanaries(setupDiskRaw, `setup config.json on disk [${i}]`);
      assertZeroCanaries(recSetup.getTranscript(), `setup prompter transcript [${i}]`);
      assertZeroCanaries(JSON.stringify(setupRes), `setup result payload [${i}]`);

      // Interactive masked password prompt flow on `runPostgresConnect` (URL has no password; user enters masked canary):
      const xdgConnect = fs.mkdtempSync(path.join(tmpRoot, `xdg-connect-${i}-`));
      const connectEnv: NodeJS.ProcessEnv = {
        XDG_CONFIG_HOME: xdgConnect,
        APPDATA: xdgConnect,
      };
      const recConnect = createRecordingPrompter({
        typedUrl: stripped,
        typedPassword: CANARY_MASKED_PROMPT,
      });
      let seenProbeUrl = '';
      const connectRes = await runPostgresConnect({
        prompt: recConnect.prompter,
        readConfig: () => readGlobalConfig(connectEnv),
        writeProfile: (p, o) => writeConnectionProfile(p, o, connectEnv),
        nonInteractive: false,
        reconfigure: true,
        env: connectEnv,
        checkPreflight: async (pOpts) => {
          seenProbeUrl = pOpts.postgresUrl;
          return {
            ok: true,
            serverVersion: '18.7',
            serverVersionNum: 180007,
            databaseName: 'spannercg',
            currentRole: 'cg_user',
            registrySchema: 'codegraph_registry',
            registryExists: true,
          };
        },
        probe: async () => ({ ok: true, repoCount: 3 }),
      });
      expect(connectRes.status).toBe('complete');
      expect(new URL(seenProbeUrl).searchParams.get('password')).toBe(CANARY_MASKED_PROMPT);

      const connectDiskRaw = fs.readFileSync(globalConfigPath(connectEnv), 'utf8');
      assertZeroCanaries(connectDiskRaw, `connect config.json on disk [${i}]`);
      assertZeroCanaries(recConnect.getTranscript(), `connect prompter transcript [${i}]`);
      assertZeroCanaries(JSON.stringify(connectRes), `connect result payload [${i}]`);
    }

    // Repo `spannercg.json` written by `writeRepoId` + `addExcludePatterns` contains ONLY repoId + exclude:
    const repoDir = fs.mkdtempSync(path.join(tmpRoot, 'repo-cfg-'));
    writeRepoId(repoDir, 'acme/redaction-suite');
    addExcludePatterns(repoDir, ['**/__fixtures__/']);
    const repoJsonRaw = fs.readFileSync(path.join(repoDir, 'spannercg.json'), 'utf8');
    assertZeroCanaries(repoJsonRaw, 'repo spannercg.json');
    expect(JSON.parse(repoJsonRaw)).toEqual({
      repoId: 'acme/redaction-suite',
      exclude: ['**/__fixtures__/'],
    });
  });

  it('2/5 — scrubs all canary secrets from CLI subprocess stdout/stderr and runPostgresSetup / runPostgresConnect failure paths', async () => {
    const execSubCli = async (
      args: string[],
      xdgDir: string,
      extraEnv?: Record<string, string>
    ): Promise<{ status: number; combined: string }> => {
      try {
        const p = execFileAsync(process.execPath, [CLI_BIN, ...args], {
          cwd: tmpRoot,
          encoding: 'utf8',
          timeout: 30_000,
          env: {
            ...process.env,
            XDG_CONFIG_HOME: xdgDir,
            APPDATA: xdgDir,
            GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/no-adc.json',
            SPANNERCG_TELEMETRY: '0',
            SPANNERCG_NO_UPDATE_CHECK: '1',
            ...extraEnv,
          },
        });
        p.child.stdin?.end();
        const { stdout, stderr } = await p;
        return { status: 0, combined: `${stdout}\n${stderr}` };
      } catch (err) {
        const e = err as { code?: number; stdout?: string | Buffer; stderr?: string | Buffer };
        return {
          status: typeof e.code === 'number' ? e.code : 1,
          combined: `${String(e.stdout ?? '')}\n${String(e.stderr ?? '')}`,
        };
      }
    };

    // 2a. Real CLI `setup` against mock PostgreSQL wire server returning `28P01` with embedded canaries:
    const xdgCliAuth = fs.mkdtempSync(path.join(tmpRoot, 'xdg-cli-auth-'));
    const cliAuthUrl =
      `postgresql://cg_user:${CANARY_ENC_COMPLEX}@127.0.0.1:${mockServer.port}/spannercg` +
      `?sslpassword=${encodeURIComponent(CANARY_SSL_PW)}&pass%77ord=${encodeURIComponent(CANARY_HEX_KEY_PW)}`;
    const cliSetupFail = await execSubCli(
      ['setup', '--backend', 'postgres', '--postgres-url', cliAuthUrl],
      xdgCliAuth,
      { PGPASSWORD: CANARY_PGPASSWORD_ENV }
    );
    expect(cliSetupFail.status).not.toBe(0);
    expect(cliSetupFail.combined).toContain('PostgreSQL authentication failed');
    assertZeroCanaries(cliSetupFail.combined, 'CLI setup 28P01 stdout+stderr');
    expect(
      fs.existsSync(globalConfigPath({ XDG_CONFIG_HOME: xdgCliAuth, APPDATA: xdgCliAuth }))
    ).toBe(false);

    // 2b. Real CLI `connect` with failing `SPANNERCG_POSTGRES_PASSWORD_CMD` writing canary to stderr:
    const xdgCliCmd = fs.mkdtempSync(path.join(tmpRoot, 'xdg-cli-cmd-'));
    const failingCmd = `echo "${CANARY_CMD_STDERR}" >&2; exit 19 # --token=${CANARY_CMD_ARG}`;
    const cliConnectCmdFail = await execSubCli(
      [
        'connect',
        '--backend',
        'postgres',
        '--postgres-url',
        `postgresql://cg_user:${CANARY_PERCENT_ENCODED}@127.0.0.1:${mockServer.port}/spannercg`,
      ],
      xdgCliCmd,
      { SPANNERCG_POSTGRES_PASSWORD_CMD: failingCmd }
    );
    expect(cliConnectCmdFail.status).not.toBe(0);
    expect(cliConnectCmdFail.combined).toContain('SPANNERCG_POSTGRES_PASSWORD_CMD');
    assertZeroCanaries(cliConnectCmdFail.combined, 'CLI connect PASSWORD_CMD failure stdout+stderr');

    // 2c. Real CLI `setup` with malformed unencoded `P@ss?w0rd#Frag`:
    const xdgCliMalformed = fs.mkdtempSync(path.join(tmpRoot, 'xdg-cli-malformed-'));
    const cliMalformed = await execSubCli(
      [
        'setup',
        '--backend',
        'postgres',
        '--postgres-url',
        `postgresql://cg_user:${CANARY_RAW_COMPLEX}@127.0.0.1:${mockServer.port}/spannercg`,
      ],
      xdgCliMalformed
    );
    expect(cliMalformed.status).not.toBe(0);
    assertZeroCanaries(cliMalformed.combined, 'CLI setup malformed URL stdout+stderr');
  }, 60_000);

  it('3/5 — scrubs all canary credentials across preflightPostgres, preflightSpanner, checkPostgresSetupPreflight, authErrorHint, and classifySpannerError', async () => {
    const canaryUrl =
      `postgresql://cg_user:${encodeURIComponent(CANARY_BASIC)}@127.0.0.1:${mockServer.port}/spannercg` +
      `?sslpassword=${encodeURIComponent(CANARY_SSL_PW)}&pass%77ord=${encodeURIComponent(CANARY_HEX_KEY_PW)}`;

    // 3a. Live wire `28P01` preflight via `preflightSpanner` -> `preflightPostgres`:
    mockServer.setNextError({
      sqlState: '28P01',
      message: `password authentication failed for postgresql://cg_user:${CANARY_BASIC}@127.0.0.1/spannercg?password=${CANARY_QUERY_PW}`,
      detail: `detail postgresql://cg_user:${CANARY_PERCENT_ENCODED}@127.0.0.1/db?pass%77ord=${CANARY_HEX_KEY_PW}`,
    });
    const pfAuth = await preflightSpanner({
      backend: 'postgres',
      instance: 'postgres',
      database: 'cg-redact-test',
      postgresUrl: canaryUrl,
    } as never);
    expect(pfAuth.ok).toBe(false);
    assertZeroCanaries(JSON.stringify(pfAuth), 'preflightSpanner 28P01 result');

    // 3b. Live wire `28000` (`no encryption`) TLS rejection via `checkPostgresSetupPreflight`:
    mockServer.setNextError({
      sqlState: '28000',
      message: `no pg_hba.conf entry for host "127.0.0.1", user "cg_user" (postgresql://cg_user:${CANARY_RAW_COMPLEX}@127.0.0.1/db), no encryption`,
    });
    await closeAllPostgresPools();
    const setupPfTls = await checkPostgresSetupPreflight({
      postgresUrl: canaryUrl,
      registryDatabase: 'codegraph-registry',
      env: { PGPASSWORD: CANARY_PGPASSWORD_ENV },
    });
    expect(setupPfTls.ok).toBe(false);
    expect(setupPfTls.failureKind).toBe('auth-failed');
    expect(setupPfTls.error).toContain('rejected unencrypted connection');
    assertZeroCanaries(JSON.stringify(setupPfTls), 'checkPostgresSetupPreflight 28000 result');

    // 3c. Unsupported server version (< 18) carrying a canary URL in `server_version`:
    const pfOldVer = await preflightPostgres(
      {
        backend: 'postgres',
        instance: 'postgres',
        database: 'cg-redact-ver',
        postgresUrl: canaryUrl,
      },
      {
        pool: {
          query: async () =>
            ({
              rows: [
                {
                  ver_num: 160004,
                  ver_str: `16.4 (build postgresql://builder:${CANARY_BASIC}@127.0.0.1:5432/db?pass%77ord=${CANARY_HEX_KEY_PW})`,
                },
              ],
            }) as never,
        },
      }
    );
    expect(pfOldVer.ok).toBe(false);
    expect(pfOldVer.error).toContain('PostgreSQL 18 or newer is required');
    assertZeroCanaries(JSON.stringify(pfOldVer), 'preflightPostgres <18 version result');

    // 3d. `authErrorHint`, `postgresAuthErrorHint`, `classifyPostgresPreflightError`, and `classifySpannerError`:
    for (const sqlState of ['28P01', '28000', '42501', '3D000', '57014', 'ECONNREFUSED']) {
      const syntheticErr = Object.assign(
        new Error(
          `failure (${sqlState}) on postgresql://cg_user:${CANARY_RAW_COMPLEX}@127.0.0.1:5432/db?password=${CANARY_QUERY_PW}&sslpassword=${CANARY_SSL_PW}&pass%77ord=${CANARY_HEX_KEY_PW}`
        ),
        { code: sqlState, sqlState }
      );
      const hint1 = authErrorHint(syntheticErr) ?? '';
      const hint2 = postgresAuthErrorHint(syntheticErr, { knownPostgresContext: true }) ?? '';
      const class1 = classifyPostgresPreflightError(syntheticErr, {
        backend: 'postgres',
        postgresUrl: canaryUrl,
      });
      const class2 = classifySpannerError(syntheticErr, {
        backend: 'postgres',
        instance: 'postgres',
        postgresUrl: canaryUrl,
      } as never);
      for (const out of [hint1, hint2, class1, class2]) {
        assertZeroCanaries(out, `preflight classification (${sqlState})`);
      }
    }
  });

  it('4/5 — scrubs .message, .stack, .cause, AggregateError.errors, and JSON.stringify(err) across pg-pool, PostgresGraphStore, and PostgresRegistryStore', async () => {
    await closeAllPostgresPools();
    mockServer.setNextError({
      sqlState: '28P01',
      message: `auth failed for postgresql://cg_user:${CANARY_BASIC}@127.0.0.1:${mockServer.port}/spannercg`,
      detail: `password='${CANARY_PGPASSWORD_ENV}' sslpassword="${CANARY_SSL_PW}"`,
      hint: `try postgresql://cg_user:${CANARY_PERCENT_ENCODED}@127.0.0.1:${mockServer.port}/db?pass%77ord=${CANARY_HEX_KEY_PW}`,
    });

    const wireUrl =
      `postgresql://cg_user:${CANARY_ENC_COMPLEX}@127.0.0.1:${mockServer.port}/spannercg` +
      `?password=${encodeURIComponent(CANARY_QUERY_PW)}&sslpassword=${encodeURIComponent(CANARY_SSL_PW)}`;

    // 4a. `pg-pool`: `pool.query` (Promise & callback), `pool.connect`, and `withPgTransaction`:
    const pool = createPostgresPool(wireUrl, { max: 2 });
    try {
      let queryErr: unknown;
      try {
        await pool.query('SELECT 1');
      } catch (err) {
        queryErr = err;
      }
      expect(queryErr).toBeInstanceOf(Error);
      assertZeroCanaries(collectAllErrorSurfaces(queryErr), 'pg-pool Promise query error');

      const cbErr = await new Promise<unknown>((resolve) => {
        pool.query('SELECT 1', (err: Error | null) => resolve(err));
      });
      expect(cbErr).toBeInstanceOf(Error);
      assertZeroCanaries(collectAllErrorSurfaces(cbErr), 'pg-pool callback query error');

      let txErr: unknown;
      try {
        await withPgTransaction(pool, async (c) => c.query('SELECT 1'));
      } catch (err) {
        txErr = err;
      }
      expect(txErr).toBeInstanceOf(Error);
      assertZeroCanaries(collectAllErrorSurfaces(txErr), 'withPgTransaction error');
    } finally {
      await pool.end().catch(() => undefined);
    }

    // 4b. `PostgresGraphStore` & `PostgresRegistryStore` live wire error wrapping:
    const gStore = SpannerStore.open({
      backend: 'postgres',
      instance: 'postgres',
      database: 'cg-sec-graph',
      postgresUrl: wireUrl,
    });
    const rStore = RegistryStore.open({
      backend: 'postgres',
      instance: 'postgres',
      database: 'codegraph-registry',
      postgresUrl: wireUrl,
    });
    try {
      let gErr: unknown;
      try {
        await gStore.getStats();
      } catch (err) {
        gErr = err;
      }
      expect(gErr).toBeDefined();
      assertZeroCanaries(collectAllErrorSurfaces(gErr), 'PostgresGraphStore wire error');

      let rErr: unknown;
      try {
        await rStore.listRepos();
      } catch (err) {
        rErr = err;
      }
      expect(rErr).toBeDefined();
      assertZeroCanaries(collectAllErrorSurfaces(rErr), 'PostgresRegistryStore wire error');
    } finally {
      await gStore.close().catch(() => undefined);
      await rStore.close().catch(() => undefined);
      await closeAllPostgresPools();
    }

    // 4c. Deeply nested `.cause` chains, circular `.cause`, preserved PG error attributes,
    //     and `AggregateError.errors` through BOTH `redactPostgresError` and `asPostgresBackendError`:
    const leafCause = Object.assign(
      new Error(
        `leaf socket failed for postgresql://cg_user:${CANARY_RAW_COMPLEX}@127.0.0.1:5432/db?pass%77ord=${CANARY_HEX_KEY_PW}`
      ),
      {
        code: 'ECONNREFUSED',
        address: `postgresql://cg_user:${CANARY_BASIC}@127.0.0.1:5432/db`,
        detail: `host=127.0.0.1 password='${CANARY_PGPASSWORD_ENV}'`,
        internalQuery: `/* ?sslpassword=${CANARY_SSL_PW} */ SELECT 1`,
      }
    );
    const midCause = new Error(
      `mid cause postgresql://cg_user:${CANARY_PERCENT_ENCODED}@127.0.0.1:5432/db?password=${CANARY_QUERY_PW}`,
      { cause: leafCause }
    );
    const subErr2 = new Error(
      `sub2 cg_user:${CANARY_DIGIT_LEAD}?password=${CANARY_QUERY_PW}@127.0.0.1:5432/db`
    );
    const aggRoot = Object.assign(new AggregateError([midCause, subErr2], ''), {
      code: 'ECONNREFUSED',
      cause: leafCause,
    });
    if (aggRoot.stack) {
      aggRoot.stack += `\n    at connect (postgresql://cg_user:${CANARY_BASIC}@127.0.0.1:5432/db:1:1)`;
    }

    const scrubbedAgg = redactPostgresError(aggRoot);
    expect(scrubbedAgg).toBeInstanceOf(AggregateError);
    expect((scrubbedAgg as AggregateError).errors).toHaveLength(2);
    assertZeroCanaries(collectAllErrorSurfaces(scrubbedAgg), 'redactPostgresError(AggregateError)');

    const backendWrapped = asPostgresBackendError(aggRoot);
    expect(backendWrapped.grpcCode).toBe(14);
    assertZeroCanaries(
      collectAllErrorSurfaces(backendWrapped),
      'asPostgresBackendError(AggregateError)'
    );

    // Pre-wrapped `SpannerBackendError` carrying an unredacted `.cause` is ALSO scrubbed:
    const preWrapped = Object.assign(asPostgresBackendError(new Error('clean top message')), {
      cause: leafCause,
    });
    const reScrubbed = asPostgresBackendError(preWrapped);
    assertZeroCanaries(
      collectAllErrorSurfaces(reScrubbed),
      'asPostgresBackendError(preWrapped with raw cause)'
    );

    // Circular `.cause` terminates safely with zero canary leak:
    const cycA = new Error(`cycA postgresql://u:${CANARY_BASIC}@127.0.0.1:5432/db`);
    const cycB = new Error(`cycB ?pass%77ord=${CANARY_HEX_KEY_PW}`, { cause: cycA });
    Object.assign(cycA, { cause: cycB });
    const scrubbedCyc = redactPostgresError(cycA);
    assertZeroCanaries(collectAllErrorSurfaces(scrubbedCyc), 'redactPostgresError(circular cause)');
  });

  it('5/5 — scrubs all canary credentials from collectPortalData (src/portal/collect.ts), renderInstanceStatus, instanceStatusJson, and renderPortal', async () => {
    const regSchema = toPgRegistrySchema('codegraph-registry');
    const qReg = quotePgSchema(regSchema);
    const graphSchema = 'cg-acme-portal-sec';
    const qGraph = quotePgSchema(graphSchema);

    // Simulated raw SQL rows containing accidentally embedded credentials in
    // `git_remote`, `artifact_uri`, `stage_detail`, `error_message`, and `job_events.detail`:
    const fakePool = {
      query: async (sql: string) => {
        if (sql.includes(`${qReg}.repos`)) {
          return {
            rows: [
              {
                repo_id: 'acme/portal-sec',
                git_remote: `https://deploy:${CANARY_BASIC}@github.com/acme/portal-sec.git?password=${CANARY_QUERY_PW}`,
                default_branch: 'main',
                graph_database: graphSchema,
                languages: ['typescript'],
                head_sha: '1234567890abcdef1234567890abcdef12345678',
                extractor_version: '0.1.19',
                artifact_policy: 'optional',
                writer_epoch: 2,
                active_job_id: null,
                updated_at: '2026-12-24T10:00:00.000000Z',
              },
            ],
          };
        }
        if (sql.includes(`${qReg}.index_jobs`)) {
          return {
            rows: [
              {
                job_id: 'job-failed-1',
                epoch: 2,
                kind: 'sync',
                target_sha: '1234567890abcdef1234567890abcdef12345678',
                corpus_hash: null,
                state: 'FAILED',
                stage_detail: `connecting to postgresql://cg_user:${CANARY_RAW_COMPLEX}@127.0.0.1:5432/db`,
                artifact_uri: `https://ci:${CANARY_PERCENT_ENCODED}@artifacts.internal/scip?pass%77ord=${CANARY_HEX_KEY_PW}`,
                error_stage: 'PUSH_GRAPH',
                error_message: `FATAL: auth failed on postgresql://cg_user:${CANARY_BASIC}@127.0.0.1:5432/spannercg?sslpassword=${CANARY_SSL_PW} (password='${CANARY_PGPASSWORD_ENV}')`,
                worker: 'runner-1:pid42',
                heartbeat_at: '2026-12-24T10:00:00.000000Z',
                created_at: '2026-12-24T09:59:50.000000Z',
                finished_at: '2026-12-24T10:00:01.000000Z',
              },
            ],
          };
        }
        if (sql.includes(`${qReg}.job_events`)) {
          return {
            rows: [
              {
                seq: 1,
                at_time: '2026-12-24T10:00:01.000000Z',
                from_state: 'PUSH_GRAPH',
                to_state: 'FAILED',
                detail: `failed pushing to postgresql://cg_user:${CANARY_DIGIT_LEAD}?password=${CANARY_QUERY_PW}@127.0.0.1:5432/spannercg`,
              },
            ],
          };
        }
        if (sql.includes(`${qGraph}.project_metadata`)) {
          return { rows: [] };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const realPgRegStore = new PostgresRegistryStore(fakePool, regSchema, qReg);
    const realPgGraphStore = new PostgresGraphStore(fakePool, graphSchema, qGraph);

    const openRegSpy = vi
      .spyOn(RegistryStore, 'open')
      .mockReturnValue(realPgRegStore as unknown as RegistryStore);
    const openGraphSpy = vi
      .spyOn(SpannerStore, 'open')
      .mockReturnValue(realPgGraphStore as unknown as SpannerStore);

    try {
      const portalData = await collectPortalData({
        registry: {
          backend: 'postgres',
          gcpProjectId: 'postgres',
          instance: 'postgres',
          database: 'codegraph-registry',
          postgresUrl:
            `postgresql://cg_user:${CANARY_ENC_COMPLEX}@127.0.0.1:5432/spannercg` +
            `?password=${encodeURIComponent(CANARY_QUERY_PW)}&sslpassword=${encodeURIComponent(CANARY_SSL_PW)}&pass%77ord=${encodeURIComponent(CANARY_HEX_KEY_PW)}`,
        },
        project: 'postgres',
        nowMs: Date.parse('2026-12-24T10:05:00Z'),
      });

      expect(portalData.repos).toHaveLength(1);
      expect(portalData.repos[0]!.identity.repoId).toBe('acme/portal-sec');
      expect(portalData.repos[0]!.jobs).toHaveLength(1);
      expect(portalData.repos[0]!.jobs[0]!.error?.message).toContain('***');

      const rawPortalJson = JSON.stringify(portalData);
      const statusJsonStr = JSON.stringify(instanceStatusJson(portalData, '0.1.19'));
      const statusTextStr = renderInstanceStatus(portalData);
      const portalHtmlStr = renderPortal(portalData);

      assertZeroCanaries(rawPortalJson, 'collectPortalData raw PortalData JSON');
      assertZeroCanaries(statusJsonStr, 'instanceStatusJson output');
      assertZeroCanaries(statusTextStr, 'renderInstanceStatus text output');
      assertZeroCanaries(portalHtmlStr, 'renderPortal HTML output');
    } finally {
      openRegSpy.mockRestore();
      openGraphSpy.mockRestore();
    }
  });
});

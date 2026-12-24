/**
 * AWS RDS / Aurora & RDS Proxy Readiness Integration Suite
 * (`__tests__/aws-rds-readiness-pg.test.ts`).
 *
 * Verifies live against real PostgreSQL 18+ (`REQ-AWS-01`, `REQ-AWS-02`,
 * `REQ-AWS-03`, `REQ-SEC-03`):
 *   1. Live TLS CA & `rds.force_ssl = 1` simulation (`ssl = on`, `pg_hba.conf`
 *      `hostnossl ... reject` + `hostssl ... scram-sha-256`, self-signed Root CA,
 *      server TLS certificate with `SAN = DNS:localhost, IP:127.0.0.1`,
 *      mismatched-SAN server certificate `DNS:rds.example.internal`, and an
 *      untrusted second CA):
 *        a) `sslmode=disable` rejected by `hostssl` with actionable TLS hint.
 *        b) `sslmode=allow` upgrades plaintext -> TLS and succeeds.
 *        c) `sslmode=prefer` and `sslmode=require` connect over TLS (`pg_stat_ssl.ssl = true`).
 *        d) `sslmode=verify-ca` fails closed without CA, rejects untrusted CA,
 *           and succeeds with valid Root CA (`PGSSLROOTCERT` and `?sslrootcert=`).
 *        e) `sslmode=verify-full` succeeds when `localhost` / `127.0.0.1` matches
 *           cert SAN, and rejects hostname/IP mismatch when server cert SAN is
 *           `DNS:rds.example.internal` (while `verify-ca` still accepts the CA).
 *   2. Live 15-minute IAM token rotation (`SPANNERCG_POSTGRES_PASSWORD_CMD`):
 *      rotates role password on the server (`ALTER ROLE ... WITH PASSWORD`) and
 *      updates token output while `PostgresGraphStore` + `PostgresRegistryStore`
 *      remain open on a shared `pg.Pool`; concurrent connection bursts and
 *      post-idle reconnects transparently refresh Token V1 -> V2 -> V3 with zero
 *      caller failure, and command failures leak neither command args nor stderr.
 *   3. Least-privilege roles (`rolsuper = false`, `rolcreatedb = false`,
 *      `rolcreaterole = false` on `appUrl`; `SELECT`-only `readerUrl`),
 *      transaction-pooler session-state discipline (`0` `pg_prepared_statements`,
 *      `0` session `advisory` `pg_locks`, unmodified `search_path` across pooled
 *      connections), and zero GCP/ADC/`gcloud` egress.
 */

import { it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import CodeGraph from '../src/index';
import {
  quotePgSchema,
  stripPostgresUrlCredentials,
  toPgRegistrySchema,
} from '../src/backends/postgres/pg-ident';
import {
  closeAllPostgresPools,
  closePostgresPool,
  createPostgresPool,
  getActivePostgresPoolCount,
  getSharedPostgresPool,
} from '../src/backends/postgres/pg-pool';
import {
  postgresAuthErrorHint,
  preflightPostgres,
} from '../src/backends/postgres/postgres-preflight';
import { __clearAttachCachesForTests } from '../src/db/attach-resolver';
import { SpannerConfigError } from '../src/db/connection-profile';
import { defaultSpannerDatabaseId } from '../src/db/spanner-config';
import { authErrorHint } from '../src/db/spanner-preflight';
import { SpannerStore } from '../src/db/spanner-store';
import { JobLedger, newJobId } from '../src/registry/job-ledger';
import { RegistryStore } from '../src/registry/registry-store';
import {
  describePg,
  findPgBinDir,
  quoteTestSchema,
  requirePg,
  type PgTestEnvironment,
} from './helpers/pg-test-env';

const CLI_BIN = path.resolve(__dirname, '..', 'dist', 'bin', 'codegraph.js');
const EGRESS_GUARD = path.resolve(__dirname, 'helpers', 'egress-guard.cjs');

// Preload egress-guard in-process (`REQ-SEC-03`):
// eslint-disable-next-line @typescript-eslint/no-require-imports
require(EGRESS_GUARD);

function allocateLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function isLoopback(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function extractPasswordFromUrl(rawUrl: string): string {
  const u = new URL(rawUrl);
  return u.password ? decodeURIComponent(u.password) : '';
}

function findPg18PlusBinDir(): string | null {
  const dir = findPgBinDir();
  if (!dir) return null;
  try {
    const out = execFileSync(path.join(dir, 'pg_ctl'), ['--version'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const m = /(\d+)(?:\.\d+)?/.exec(out);
    if (m && Number(m[1]) >= 18) {
      return dir;
    }
  } catch {
    /* fall through */
  }
  return null;
}

interface TlsPkiMaterial {
  readonly caCertPath: string;
  readonly untrustedCaCertPath: string;
  readonly validServerCertPath: string;
  readonly validServerKeyPath: string;
  readonly badSanServerCertPath: string;
  readonly badSanServerKeyPath: string;
}

function generateTlsPki(certDir: string): TlsPkiMaterial {
  fs.mkdirSync(certDir, { recursive: true, mode: 0o700 });
  const caKeyPath = path.join(certDir, 'root-ca.key');
  const caCertPath = path.join(certDir, 'root-ca.crt');
  const untrustedKeyPath = path.join(certDir, 'untrusted-ca.key');
  const untrustedCaCertPath = path.join(certDir, 'untrusted-ca.crt');

  const validServerKeyPath = path.join(certDir, 'valid-server.key');
  const validServerCsrPath = path.join(certDir, 'valid-server.csr');
  const validServerCertPath = path.join(certDir, 'valid-server.crt');
  const validExtPath = path.join(certDir, 'valid-server-ext.cnf');

  const badSanServerKeyPath = path.join(certDir, 'badsan-server.key');
  const badSanServerCsrPath = path.join(certDir, 'badsan-server.csr');
  const badSanServerCertPath = path.join(certDir, 'badsan-server.crt');
  const badSanExtPath = path.join(certDir, 'badsan-server-ext.cnf');

  // 1. Trusted Root CA
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      caKeyPath,
      '-out',
      caCertPath,
      '-days',
      '2',
      '-subj',
      '/CN=SpannerCG RDS Sim Root CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
    ],
    { stdio: 'pipe' }
  );

  // 2. Independent Untrusted Root CA
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      untrustedKeyPath,
      '-out',
      untrustedCaCertPath,
      '-days',
      '2',
      '-subj',
      '/CN=SpannerCG Untrusted Root CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
    ],
    { stdio: 'pipe' }
  );

  // 3. Valid Server Cert (SAN = DNS:localhost, IP:127.0.0.1) signed by Trusted Root CA
  fs.writeFileSync(
    validExtPath,
    [
      'basicConstraints=CA:FALSE',
      'keyUsage=critical,digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth',
      'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '',
    ].join('\n'),
    'utf8'
  );
  execFileSync(
    'openssl',
    [
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      validServerKeyPath,
      '-out',
      validServerCsrPath,
      '-subj',
      '/CN=localhost',
    ],
    { stdio: 'pipe' }
  );
  execFileSync(
    'openssl',
    [
      'x509',
      '-req',
      '-in',
      validServerCsrPath,
      '-CA',
      caCertPath,
      '-CAkey',
      caKeyPath,
      '-CAcreateserial',
      '-out',
      validServerCertPath,
      '-days',
      '2',
      '-sha256',
      '-extfile',
      validExtPath,
    ],
    { stdio: 'pipe' }
  );
  fs.chmodSync(validServerKeyPath, 0o600);

  // 4. Mismatched-SAN Server Cert (SAN = DNS:rds.example.internal) signed by Trusted Root CA
  fs.writeFileSync(
    badSanExtPath,
    [
      'basicConstraints=CA:FALSE',
      'keyUsage=critical,digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth',
      'subjectAltName=DNS:rds.example.internal',
      '',
    ].join('\n'),
    'utf8'
  );
  execFileSync(
    'openssl',
    [
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      badSanServerKeyPath,
      '-out',
      badSanServerCsrPath,
      '-subj',
      '/CN=rds.example.internal',
    ],
    { stdio: 'pipe' }
  );
  execFileSync(
    'openssl',
    [
      'x509',
      '-req',
      '-in',
      badSanServerCsrPath,
      '-CA',
      caCertPath,
      '-CAkey',
      caKeyPath,
      '-CAcreateserial',
      '-out',
      badSanServerCertPath,
      '-days',
      '2',
      '-sha256',
      '-extfile',
      badSanExtPath,
    ],
    { stdio: 'pipe' }
  );
  fs.chmodSync(badSanServerKeyPath, 0o600);

  return {
    caCertPath,
    untrustedCaCertPath,
    validServerCertPath,
    validServerKeyPath,
    badSanServerCertPath,
    badSanServerKeyPath,
  };
}

interface TlsPgCluster {
  readonly port: number;
  readonly database: string;
  readonly pki: TlsPkiMaterial;
  readonly adminUrl: string;
  readonly writerUser: string;
  readonly writerPassword: string;
  readonly writerBaseUrl: string;
  readonly readerUser: string;
  readonly readerPassword: string;
  readonly readerBaseUrl: string;
  readonly iamUser: string;
  readonly iamInitialPassword: string;
  rotateIamPassword(newPassword: string): Promise<void>;
  grantReaderSchema(schemaName: string): Promise<void>;
  swapServerCertificate(certPath: string, keyPath: string): Promise<void>;
  stop(): Promise<void>;
}

async function bootTlsEnforcedPgCluster(baseDir: string): Promise<TlsPgCluster> {
  const pki = generateTlsPki(path.join(baseDir, 'pki'));
  const port = await allocateLoopbackPort();
  const database = 'spannercg';
  const adminUser = 'cg_tls_admin';
  const adminPass = `pw_tls_adm_${randomBytes(8).toString('hex')}`;
  const writerUser = 'cg_tls_writer';
  const writerPassword = `pw_tls_wr_${randomBytes(8).toString('hex')}`;
  const readerUser = 'cg_tls_reader';
  const readerPassword = `pw_tls_ro_${randomBytes(8).toString('hex')}`;
  const iamUser = 'cg_iam_writer';
  const iamInitialPassword = `rds_iam_tok_v1_${randomBytes(8).toString('hex')}`;

  const hbaContent = [
    '# Simulate AWS RDS rds.force_ssl = 1 (reject plaintext TCP, require TLS + SCRAM):',
    '# Uses `all` for client CIDR so both local loopback (127.0.0.1 / ::1) and Docker',
    '# bridge NAT gateways (172.17.0.1 in -p 127.0.0.1:<port>:5432 CI fallback) match.',
    'local     all             all                                     scram-sha-256',
    'hostnossl all             all             all                     reject',
    'hostssl   all             all             all                     scram-sha-256',
    '',
  ].join('\n');

  const pg18BinDir = findPg18PlusBinDir();
  let syncTeardown: (() => void) | null = null;
  let swapCertFilesImpl: (certPath: string, keyPath: string) => void;

  if (pg18BinDir) {
    const initdbBin = path.join(pg18BinDir, 'initdb');
    const pgCtlBin = path.join(pg18BinDir, 'pg_ctl');
    const dataDir = path.join(baseDir, 'pgdata');
    const sockDir = path.join(baseDir, 'sock');
    const pwFile = path.join(baseDir, 'pwfile');
    const logFile = path.join(baseDir, 'postgres-tls.log');
    fs.mkdirSync(sockDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(pwFile, `${adminPass}\n`, { mode: 0o600 });

    const cleanEnv: NodeJS.ProcessEnv = { ...process.env, LC_ALL: 'C', LANG: 'C' };
    execFileSync(
      initdbBin,
      [
        '-D',
        dataDir,
        '-U',
        adminUser,
        `--pwfile=${pwFile}`,
        '--encoding=UTF8',
        '--locale=C',
        '-A',
        'scram-sha-256',
      ],
      { env: cleanEnv, stdio: 'pipe' }
    );
    fs.rmSync(pwFile, { force: true });

    const activeCert = path.join(dataDir, 'server.crt');
    const activeKey = path.join(dataDir, 'server.key');
    fs.copyFileSync(pki.validServerCertPath, activeCert);
    fs.copyFileSync(pki.validServerKeyPath, activeKey);
    fs.chmodSync(activeCert, 0o644);
    fs.chmodSync(activeKey, 0o600);
    fs.writeFileSync(path.join(dataDir, 'pg_hba.conf'), hbaContent, { mode: 0o600 });

    const pgOpts = [
      `-k "${sockDir}"`,
      '-h 127.0.0.1',
      `-p ${port}`,
      '-c ssl=on',
      '-c ssl_cert_file=server.crt',
      '-c ssl_key_file=server.key',
      '-c shared_buffers=32MB',
      '-c fsync=off',
      '-c synchronous_commit=off',
      '-c full_page_writes=off',
      '-c max_connections=48',
    ].join(' ');

    execFileSync(pgCtlBin, ['-D', dataDir, '-l', logFile, '-o', pgOpts, '-w', 'start'], {
      env: cleanEnv,
      stdio: 'pipe',
    });

    syncTeardown = () => {
      try {
        execFileSync(pgCtlBin, ['-D', dataDir, '-m', 'immediate', '-w', 'stop'], {
          env: cleanEnv,
          stdio: 'ignore',
        });
      } catch {
        /* already stopped */
      }
    };

    swapCertFilesImpl = (certPath: string, keyPath: string) => {
      fs.copyFileSync(certPath, activeCert);
      fs.copyFileSync(keyPath, activeKey);
      fs.chmodSync(activeCert, 0o644);
      fs.chmodSync(activeKey, 0o600);
    };
  } else {
    // Fallback for Docker-only CI VMs (e.g. GitHub Actions ubuntu-24.04 without host PG 18 binaries):
    const containerName = `cg-tls-rds-${process.pid}-${randomBytes(3).toString('hex')}`;
    const mountDir = path.join(baseDir, 'docker-tls');
    fs.mkdirSync(mountDir, { recursive: true, mode: 0o755 });
    const mountedCert = path.join(mountDir, 'active.crt');
    const mountedKey = path.join(mountDir, 'active.key');
    const mountedHba = path.join(mountDir, 'pg_hba.conf');
    fs.copyFileSync(pki.validServerCertPath, mountedCert);
    fs.copyFileSync(pki.validServerKeyPath, mountedKey);
    fs.writeFileSync(mountedHba, hbaContent, 'utf8');
    fs.chmodSync(mountedCert, 0o644);
    fs.chmodSync(mountedKey, 0o644);
    fs.chmodSync(mountedHba, 0o644);

    execFileSync(
      'docker',
      [
        'run',
        '-d',
        '--name',
        containerName,
        '-p',
        `127.0.0.1:${port}:5432`,
        '-v',
        `${mountDir}:/tls-src:ro`,
        '-e',
        `POSTGRES_USER=${adminUser}`,
        '-e',
        `POSTGRES_PASSWORD=${adminPass}`,
        '-e',
        `POSTGRES_DB=${database}`,
        'postgres:18-alpine',
        'sh',
        '-c',
        'mkdir -p /tmp/pgtls && cp /tls-src/active.crt /tmp/pgtls/server.crt && cp /tls-src/active.key /tmp/pgtls/server.key && cp /tls-src/pg_hba.conf /tmp/pgtls/pg_hba.conf && chmod 600 /tmp/pgtls/server.key /tmp/pgtls/pg_hba.conf && chown -R postgres:postgres /tmp/pgtls && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/pgtls/server.crt -c ssl_key_file=/tmp/pgtls/server.key -c hba_file=/tmp/pgtls/pg_hba.conf',
      ],
      { stdio: 'pipe' }
    );

    syncTeardown = () => {
      try {
        execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore' });
      } catch {
        /* ignore */
      }
    };

    swapCertFilesImpl = (certPath: string, keyPath: string) => {
      fs.copyFileSync(certPath, mountedCert);
      fs.copyFileSync(keyPath, mountedKey);
      fs.chmodSync(mountedCert, 0o644);
      fs.chmodSync(mountedKey, 0o644);
      execFileSync(
        'docker',
        [
          'exec',
          containerName,
          'sh',
          '-c',
          'cp /tls-src/active.crt /tmp/pgtls/server.crt && cp /tls-src/active.key /tmp/pgtls/server.key && chmod 600 /tmp/pgtls/server.key && chown postgres:postgres /tmp/pgtls/server.crt /tmp/pgtls/server.key',
        ],
        { stdio: 'pipe' }
      );
    };

    // Wait for Docker container readiness over TLS:
    const probeUrl = `postgresql://${adminUser}:${encodeURIComponent(adminPass)}@127.0.0.1:${port}/${database}?sslmode=require`;
    let ready = false;
    for (let i = 0; i < 40; i++) {
      const p = createPostgresPool(probeUrl, { max: 1, connectionTimeoutMillis: 1_500 });
      try {
        await p.query('SELECT 1');
        ready = true;
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 500));
      } finally {
        await p.end().catch(() => undefined);
      }
    }
    if (!ready) {
      syncTeardown();
      throw new Error('Timed out waiting for TLS PostgreSQL container to start');
    }
  }

  const onProcessExit = () => {
    if (syncTeardown) {
      const fn = syncTeardown;
      syncTeardown = null;
      fn();
    }
  };
  process.on('exit', onProcessExit);

  try {
    if (pg18BinDir) {
      const bootPool = createPostgresPool(
        `postgresql://${adminUser}:${encodeURIComponent(adminPass)}@127.0.0.1:${port}/postgres?sslmode=require`,
        { max: 1 }
      );
      try {
        await bootPool.query(`CREATE DATABASE "${database}"`);
      } finally {
        await bootPool.end();
      }
    }

    const adminUrl = `postgresql://${adminUser}:${encodeURIComponent(adminPass)}@127.0.0.1:${port}/${database}?sslmode=verify-full&sslrootcert=${encodeURIComponent(pki.caCertPath)}`;
    const adminPool = createPostgresPool(adminUrl, { max: 2 });
    try {
      await adminPool.query('CREATE EXTENSION IF NOT EXISTS pg_trgm').catch(() => undefined);
      await adminPool.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC').catch(() => undefined);
      await adminPool.query(
        `CREATE ROLE "${writerUser}" LOGIN PASSWORD '${writerPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE`
      );
      await adminPool.query(
        `CREATE ROLE "${readerUser}" LOGIN PASSWORD '${readerPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE`
      );
      await adminPool.query(
        `CREATE ROLE "${iamUser}" LOGIN PASSWORD '${iamInitialPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE`
      );
      await adminPool.query(
        `GRANT CONNECT, CREATE, TEMPORARY ON DATABASE "${database}" TO "${writerUser}", "${iamUser}"`
      );
      await adminPool.query(`GRANT CONNECT ON DATABASE "${database}" TO "${readerUser}"`);
    } finally {
      await adminPool.end();
    }

    const writerBaseUrl = `postgresql://${writerUser}:${encodeURIComponent(writerPassword)}@127.0.0.1:${port}/${database}`;
    const readerBaseUrl = `postgresql://${readerUser}:${encodeURIComponent(readerPassword)}@127.0.0.1:${port}/${database}`;

    return {
      port,
      database,
      pki,
      adminUrl,
      writerUser,
      writerPassword,
      writerBaseUrl,
      readerUser,
      readerPassword,
      readerBaseUrl,
      iamUser,
      iamInitialPassword,
      async rotateIamPassword(newPassword: string): Promise<void> {
        const escaped = newPassword.replace(/'/g, "''");
        const pool = createPostgresPool(adminUrl, { max: 1, env: {} });
        try {
          await pool.query(`ALTER ROLE "${iamUser}" WITH PASSWORD '${escaped}'`);
        } finally {
          await pool.end();
        }
      },
      async grantReaderSchema(schemaName: string): Promise<void> {
        const qSchema = quoteTestSchema(schemaName);
        const pool = createPostgresPool(adminUrl, { max: 1, env: {} });
        try {
          await pool.query(`GRANT USAGE ON SCHEMA ${qSchema} TO "${readerUser}"`);
          await pool.query(`GRANT SELECT ON ALL TABLES IN SCHEMA ${qSchema} TO "${readerUser}"`);
        } finally {
          await pool.end();
        }
      },
      async swapServerCertificate(certPath: string, keyPath: string): Promise<void> {
        swapCertFilesImpl(certPath, keyPath);
        const pool = createPostgresPool(
          `postgresql://${adminUser}:${encodeURIComponent(adminPass)}@127.0.0.1:${port}/${database}?sslmode=require`,
          { max: 1, env: {} }
        );
        try {
          const reloadRes = await pool.query<{ pg_reload_conf: boolean }>('SELECT pg_reload_conf()');
          expect(reloadRes.rows[0]?.pg_reload_conf).toBe(true);
        } finally {
          await pool.end();
        }
      },
      async stop(): Promise<void> {
        process.off('exit', onProcessExit);
        if (syncTeardown) {
          const fn = syncTeardown;
          syncTeardown = null;
          fn();
        }
      },
    };
  } catch (err) {
    process.off('exit', onProcessExit);
    if (syncTeardown) {
      const fn = syncTeardown;
      syncTeardown = null;
      fn();
    }
    throw err;
  }
}

function createPoisonGcloudBin(dir: string, markerFile: string): string {
  fs.mkdirSync(dir, { recursive: true });
  const sh = path.join(dir, 'gcloud');
  fs.writeFileSync(
    sh,
    `#!/bin/sh\necho "POISON_GCLOUD_INVOKED: $*" >> "${markerFile}"\nexit 99\n`,
    { mode: 0o755 }
  );
  return dir;
}

describePg(
  'AWS RDS / Aurora & RDS Proxy readiness: live TLS hostssl/CA/SAN, IAM token rotation, least-privilege roles & transaction-pooler discipline',
  () => {
    let pgEnv!: PgTestEnvironment;
    let tmpRoot = '';
    let tlsCluster: TlsPgCluster | null = null;
    let poisonBinDir = '';
    let gcloudMarker = '';
    let egressLog = '';
    const cleanupSchemasOnPgEnv: string[] = [];

    const runTag = `${process.pid % 10000}-${Date.now().toString(36).slice(-4)}`;

    beforeAll(async () => {
      pgEnv = await requirePg();
      tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-aws-rds-pg-'));
      gcloudMarker = path.join(tmpRoot, 'poison-gcloud.log');
      poisonBinDir = createPoisonGcloudBin(path.join(tmpRoot, 'poison-bin'), gcloudMarker);
      egressLog = path.join(tmpRoot, 'egress-violations.jsonl');
      tlsCluster = await bootTlsEnforcedPgCluster(path.join(tmpRoot, 'tls-cluster'));
    }, 120_000);

    afterAll(async () => {
      if (!pgEnv) return;
      try {
        await closeAllPostgresPools().catch(() => undefined);
        if (cleanupSchemasOnPgEnv.length > 0) {
          const cleanPool = createPostgresPool(pgEnv.appUrl, { max: 2 });
          try {
            for (const s of cleanupSchemasOnPgEnv) {
              await cleanPool
                .query(`DROP SCHEMA IF EXISTS ${quotePgSchema(s)} CASCADE`)
                .catch(() => undefined);
            }
          } finally {
            await cleanPool.end().catch(() => undefined);
          }
        }
      } finally {
        __clearAttachCachesForTests();
        if (tlsCluster) {
          await tlsCluster.stop().catch(() => undefined);
          tlsCluster = null;
        }
        await closeAllPostgresPools().catch(() => undefined);
        if (tmpRoot) {
          fs.rmSync(tmpRoot, { recursive: true, force: true });
        }
      }
    }, 90_000);

    it('1/3 — enforces live TLS CA & SAN verification against hostssl (rds.force_ssl=1): disable, allow, prefer, require, verify-ca, and verify-full (REQ-AWS-03)', async () => {
      const cluster = tlsCluster!;
      const pw = cluster.writerPassword;

      // (a) sslmode=disable is rejected by `hostnossl ... reject` / `hostssl` and surfaces actionable TLS remediation:
      const disableUrl = `${cluster.writerBaseUrl}?sslmode=disable`;
      const disablePool = createPostgresPool(disableUrl, { max: 1 });
      let disableErr: unknown;
      try {
        await disablePool.query('SELECT 1');
      } catch (err) {
        disableErr = err;
      } finally {
        await disablePool.end().catch(() => undefined);
      }
      expect(disableErr).toBeDefined();
      const disableMsg = String((disableErr as Error)?.message ?? '');
      expect(disableMsg).toMatch(/no encryption|rejects connection/i);
      expect(disableMsg).not.toContain(pw);

      const hint = postgresAuthErrorHint(disableErr);
      expect(hint).not.toBeNull();
      expect(hint).toContain('rejected unencrypted connection');
      expect(hint).toContain('?sslmode=require');
      expect(hint).toContain('PGSSLROOTCERT');
      expect(hint).not.toContain(pw);
      expect(authErrorHint(disableErr)).toBe(hint);

      const pfDisable = await preflightPostgres({
        backend: 'postgres',
        instance: 'postgres',
        database: `cg-tls-dis-${runTag}`,
        postgresUrl: disableUrl,
      });
      expect(pfDisable.ok).toBe(false);
      expect(pfDisable.error).toContain('rejected unencrypted connection');
      expect(pfDisable.error).toContain('?sslmode=require');
      expect(pfDisable.error).not.toContain(pw);
      await closePostgresPool(disableUrl);

      // (b) sslmode=allow starts plaintext, hits `no encryption`, negotiates fallback upgrade to TLS, and succeeds:
      const allowUrl = `${cluster.writerBaseUrl}?sslmode=allow`;
      const allowPool = createPostgresPool(allowUrl, { max: 3 });
      try {
        const [a1, a2] = await Promise.all([
          allowPool.query<{ ssl: boolean }>(
            'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()'
          ),
          allowPool.query<{ ssl: boolean }>(
            'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()'
          ),
        ]);
        expect(a1.rows[0]?.ssl).toBe(true);
        expect(a2.rows[0]?.ssl).toBe(true);
      } finally {
        await allowPool.end();
      }

      // (c) sslmode=prefer and sslmode=require connect over TLS (`pg_stat_ssl.ssl = true`):
      for (const mode of ['prefer', 'require'] as const) {
        const modeUrl = `${cluster.writerBaseUrl}?sslmode=${mode}`;
        const modePool = createPostgresPool(modeUrl, { max: 2 });
        try {
          const res = await modePool.query<{ ssl: boolean; version: string }>(
            'SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()'
          );
          expect(res.rows[0]?.ssl).toBe(true);
          expect(res.rows[0]?.version).toMatch(/^TLSv1\.[23]$/);
        } finally {
          await modePool.end();
        }
      }

      // (d) sslmode=verify-ca:
      // d-1: Fails closed (`SpannerConfigError`) when neither `PGSSLROOTCERT` nor `?sslrootcert=` is provided:
      const verifyCaNoCertUrl = `${cluster.writerBaseUrl}?sslmode=verify-ca`;
      expect(() =>
        createPostgresPool(verifyCaNoCertUrl, {
          env: {},
        })
      ).toThrow(SpannerConfigError);

      const pfVerifyCaNoCert = await preflightPostgres(
        {
          backend: 'postgres',
          instance: 'postgres',
          database: `cg-tls-vca-${runTag}`,
          postgresUrl: verifyCaNoCertUrl,
        },
        { env: {} }
      );
      expect(pfVerifyCaNoCert.ok).toBe(false);
      expect(pfVerifyCaNoCert.error).toMatch(/sslmode=verify-ca requires a root CA certificate/);
      expect(pfVerifyCaNoCert.error).not.toContain(pw);

      // d-2: Fails TLS verification when pointed at the untrusted CA:
      const verifyCaUntrustedPool = createPostgresPool(verifyCaNoCertUrl, {
        max: 1,
        env: { PGSSLROOTCERT: cluster.pki.untrustedCaCertPath },
      });
      let untrustedErr: unknown;
      try {
        await verifyCaUntrustedPool.query('SELECT 1');
      } catch (err) {
        untrustedErr = err;
      } finally {
        await verifyCaUntrustedPool.end().catch(() => undefined);
      }
      expect(untrustedErr).toBeDefined();
      expect(String((untrustedErr as Error)?.message ?? '')).toMatch(
        /certificate|self-signed|unable to verify/i
      );
      expect(String((untrustedErr as Error)?.message ?? '')).not.toContain(pw);

      // d-3: Succeeds when `PGSSLROOTCERT` OR `?sslrootcert=` points to the valid Root CA:
      const verifyCaEnvPool = createPostgresPool(verifyCaNoCertUrl, {
        max: 1,
        env: { PGSSLROOTCERT: cluster.pki.caCertPath },
      });
      try {
        const res = await verifyCaEnvPool.query<{ ssl: boolean }>(
          'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()'
        );
        expect(res.rows[0]?.ssl).toBe(true);
      } finally {
        await verifyCaEnvPool.end();
      }

      const verifyCaQueryUrl = `${cluster.writerBaseUrl}?sslmode=verify-ca&sslrootcert=${encodeURIComponent(cluster.pki.caCertPath)}`;
      const pfVerifyCaOk = await preflightPostgres(
        {
          backend: 'postgres',
          instance: 'postgres',
          database: `cg-tls-vca-${runTag}`,
          postgresUrl: verifyCaQueryUrl,
        },
        { env: {} }
      );
      expect(pfVerifyCaOk).toEqual({
        checked: true,
        ok: true,
        instanceExists: true,
        databaseExists: false,
        hasGraph: false,
      });
      await closePostgresPool(verifyCaQueryUrl, { env: {} });

      // (e) sslmode=verify-full:
      // e-1: Succeeds against BOTH `127.0.0.1` (`IP:127.0.0.1` SAN) AND `localhost` (`DNS:localhost` SAN) with valid Root CA:
      for (const targetHost of ['127.0.0.1', 'localhost'] as const) {
        const u = new URL(cluster.writerBaseUrl);
        u.hostname = targetHost;
        u.searchParams.set('sslmode', 'verify-full');
        const vfPool = createPostgresPool(u.toString(), {
          max: 1,
          env: { PGSSLROOTCERT: cluster.pki.caCertPath },
        });
        try {
          const res = await vfPool.query<{ ssl: boolean }>(
            'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()'
          );
          expect(res.rows[0]?.ssl).toBe(true);
        } finally {
          await vfPool.end();
        }
      }

      // e-2: Swap server certificate live (`pg_reload_conf`) to `SAN = DNS:rds.example.internal`
      // (signed by the SAME trusted Root CA!): `verify-ca` succeeds, while `verify-full` rejects hostname/IP mismatch!
      await cluster.swapServerCertificate(
        cluster.pki.badSanServerCertPath,
        cluster.pki.badSanServerKeyPath
      );
      try {
        // verify-ca accepts the valid CA signature despite SAN mismatch:
        const vcaBadSanPool = createPostgresPool(verifyCaNoCertUrl, {
          max: 1,
          env: { PGSSLROOTCERT: cluster.pki.caCertPath },
        });
        try {
          const vcaRes = await vcaBadSanPool.query<{ ssl: boolean }>(
            'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()'
          );
          expect(vcaRes.rows[0]?.ssl).toBe(true);
        } finally {
          await vcaBadSanPool.end();
        }

        // verify-full rejects BOTH `127.0.0.1` and `localhost` due to SAN mismatch:
        for (const targetHost of ['127.0.0.1', 'localhost'] as const) {
          const u = new URL(cluster.writerBaseUrl);
          u.hostname = targetHost;
          u.searchParams.set('sslmode', 'verify-full');
          const vfMismatchPool = createPostgresPool(u.toString(), {
            max: 1,
            env: { PGSSLROOTCERT: cluster.pki.caCertPath },
          });
          let sanErr: unknown;
          try {
            await vfMismatchPool.query('SELECT 1');
          } catch (err) {
            sanErr = err;
          } finally {
            await vfMismatchPool.end().catch(() => undefined);
          }
          expect(sanErr).toBeDefined();
          const sanMsg = String((sanErr as Error)?.message ?? '');
          expect(sanMsg).toMatch(/altnames|certificate|hostname/i);
          expect(sanMsg).not.toContain(pw);
        }
      } finally {
        await cluster.swapServerCertificate(
          cluster.pki.validServerCertPath,
          cluster.pki.validServerKeyPath
        );
      }
    }, 90_000);

    it('2/3 — rotates dynamic IAM tokens (SPANNERCG_POSTGRES_PASSWORD_CMD) live across open PostgresGraphStore + PostgresRegistryStore sharing a pg.Pool without restart or secret leaks (REQ-AWS-03)', async () => {
      const cluster = tlsCluster!;
      const iamDir = fs.mkdtempSync(path.join(tmpRoot, 'iam-rot-'));
      const tokenFile = path.join(iamDir, 'rds-iam-token');
      const countFile = path.join(iamDir, 'cmd-count');
      const writeTokenAtomic = (tok: string) => {
        const tmp = `${tokenFile}.tmp.${randomBytes(4).toString('hex')}`;
        fs.writeFileSync(tmp, `${tok}\n`, { mode: 0o600 });
        fs.renameSync(tmp, tokenFile);
      };

      const tokenV1 = cluster.iamInitialPassword;
      const tokenV2 = `rds_iam_tok_v2_${randomBytes(10).toString('hex')}`;
      const tokenV3 = `rds_iam_tok_v3_${randomBytes(10).toString('hex')}`;
      writeTokenAtomic(tokenV1);
      fs.writeFileSync(countFile, '0\n', { mode: 0o600 });

      const passwordlessIamUrl =
        `postgresql://${cluster.iamUser}@127.0.0.1:${cluster.port}/${cluster.database}` +
        `?sslmode=verify-full&sslrootcert=${encodeURIComponent(cluster.pki.caCertPath)}`;
      expect(passwordlessIamUrl).not.toContain(tokenV1);

      const iamCmd = `c=$(cat "${countFile}"); echo $((c + 1)) > "${countFile}"; cat "${tokenFile}"`;
      const savedPwCmd = process.env.SPANNERCG_POSTGRES_PASSWORD_CMD;
      const savedPoolMax = process.env.SPANNERCG_PG_POOL_MAX;

      await closeAllPostgresPools();
      process.env.SPANNERCG_POSTGRES_PASSWORD_CMD = iamCmd;
      process.env.SPANNERCG_PG_POOL_MAX = '8';

      const regDb = `reg-iam-${runTag}`;
      const graphDb = `cg-iam-graph-${runTag}`;
      const repoId = `acme/iam-svc-${runTag}`;

      let regStore: RegistryStore | null = null;
      let graphStore: SpannerStore | null = null;

      try {
        // (a) Open PostgresRegistryStore + PostgresGraphStore sharing ONE process-wide `pg.Pool` with Token V1:
        regStore = await RegistryStore.openOrCreate({
          backend: 'postgres',
          instance: 'postgres',
          database: regDb,
          postgresUrl: passwordlessIamUrl,
        });
        graphStore = await SpannerStore.create({
          backend: 'postgres',
          instance: 'postgres',
          database: graphDb,
          postgresUrl: passwordlessIamUrl,
        });

        expect(getActivePostgresPoolCount()).toBe(1);
        const sharedPool = getSharedPostgresPool(passwordlessIamUrl);
        expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(1);

        await regStore.ensureRepo(repoId, { graphDatabase: graphDb });
        await graphStore.storeFileBundles([
          {
            file: {
              path: 'src/auth.ts',
              contentHash: 'h1',
              language: 'typescript',
              size: 64,
              modifiedAt: 1000,
              indexedAt: 1000,
              nodeCount: 1,
            },
            nodes: [
              {
                id: 'fn:verifyIamToken',
                kind: 'function',
                name: 'verifyIamToken',
                qualifiedName: 'auth.verifyIamToken',
                filePath: 'src/auth.ts',
                language: 'typescript',
                startLine: 1,
                endLine: 5,
                startColumn: 0,
                endColumn: 1,
                updatedAt: 1000,
              },
            ],
            edges: [],
            refs: [],
          },
        ]);
        expect((await graphStore.getStats()).nodeCount).toBe(1);
        expect((await regStore.listRepos()).map((r) => r.repo_id)).toEqual([repoId]);
        const warmBeforeRotation = sharedPool.totalCount;
        expect(warmBeforeRotation).toBeGreaterThanOrEqual(1);
        expect(warmBeforeRotation).toBeLessThan(8);

        // (b) Simulate 15-minute IAM token rotation: rotate role password on PostgreSQL to Token V2
        // AND atomically update `tokenFile` WITHOUT closing/recreating stores or `sharedPool`!
        await cluster.rotateIamPassword(tokenV2);
        writeTokenAtomic(tokenV2);

        // (c-1) Pin the existing Token-V1 connections busy so the concurrent `graphStore` +
        // `regStore` burst MUST open brand-new physical TCP+TLS connections (`totalCount > warmBeforeRotation`):
        // stale cached V1 triggers `28P01` -> cache invalidation -> single-flight
        // `SPANNERCG_POSTGRES_PASSWORD_CMD` fetch of V2 -> seamless completion!
        const pinnedV1Clients = await Promise.all(
          Array.from({ length: warmBeforeRotation }, () => sharedPool.connect())
        );
        try {
          const symHash = createHash('sha256').update('iam.verifyIamToken()').digest();
          const [nodesRes, reposRes, repoRowRes, , , countRes] = await Promise.all([
            graphStore.getNodesByName('verifyIamToken'),
            regStore.listRepos(),
            regStore.getRepo(repoId),
            graphStore.setMetadata('iam_gen', 'v2'),
            regStore.pushFileBundles(
              repoId,
              [
                {
                  path: 'src/auth.ts',
                  fingerprint: 'fp-v2',
                  defs: [
                    {
                      symbolHash: symHash,
                      symbolNorm: 'auth.verifyIamToken',
                      symbolFull: 'auth.verifyIamToken().',
                      nodeId: 'fn:verifyIamToken',
                      kind: 'function',
                    },
                  ],
                  refs: [],
                },
              ],
              [],
              { defKeys: new Map(), refKeys: new Map() }
            ),
            graphStore.getNodeAndEdgeCount(),
          ]);

          expect(nodesRes).toHaveLength(1);
          expect(reposRes).toHaveLength(1);
          expect(repoRowRes?.repo_id).toBe(repoId);
          expect(countRes.nodes).toBe(1);
          expect(await graphStore.getMetadata('iam_gen')).toBe('v2');
          expect(sharedPool.totalCount).toBeGreaterThan(warmBeforeRotation);
          expect(Number(fs.readFileSync(countFile, 'utf8').trim())).toBe(2);
        } finally {
          for (const c of pinnedV1Clients) c.release();
        }

        // (c-2) Also prove post-idle connection expiry + rotation to Token V3 on a short-idle pool:
        const shortIdlePool = createPostgresPool(passwordlessIamUrl, {
          max: 2,
          idleTimeoutMillis: 60,
          passwordCommand: iamCmd,
          passwordCacheTtlMs: 300_000,
        });
        try {
          const rV2 = await shortIdlePool.query<{ v: number }>('SELECT 202::bigint AS v');
          expect(rV2.rows[0]?.v).toBe(202);
          // Wait for idle connection to expire naturally:
          await new Promise((r) => setTimeout(r, 150));
          expect(shortIdlePool.totalCount).toBe(0);

          await cluster.rotateIamPassword(tokenV3);
          writeTokenAtomic(tokenV3);

          const rV3 = await shortIdlePool.query<{ v: number }>('SELECT 303::bigint AS v');
          expect(rV3.rows[0]?.v).toBe(303);
        } finally {
          await shortIdlePool.end();
        }

        // Cleanup schemas using rotated Token V3 on the STILL-OPEN stores!
        await graphStore.dropDatabase();
        await regStore.dropDatabase();
      } finally {
        await graphStore?.close().catch(() => undefined);
        await regStore?.close().catch(() => undefined);
        await closeAllPostgresPools();
        if (savedPwCmd === undefined) delete process.env.SPANNERCG_POSTGRES_PASSWORD_CMD;
        else process.env.SPANNERCG_POSTGRES_PASSWORD_CMD = savedPwCmd;
        if (savedPoolMax === undefined) delete process.env.SPANNERCG_PG_POOL_MAX;
        else process.env.SPANNERCG_PG_POOL_MAX = savedPoolMax;
      }

      // (d) Failing `SPANNERCG_POSTGRES_PASSWORD_CMD` MUST NOT leak inline command arguments OR stderr!
      const canaryCmdArg = 'IAM_INLINE_ARG_SECRET_884422';
      const canaryStderr = 'IAM_STDERR_TOKEN_SECRET_993311';
      const failingCmd = `echo "${canaryStderr}" >&2; exit 23 # --secret=${canaryCmdArg}`;

      const failPool = createPostgresPool(passwordlessIamUrl, {
        max: 1,
        passwordCommand: failingCmd,
      });
      let cmdErr: unknown;
      try {
        await failPool.query('SELECT 1');
      } catch (err) {
        cmdErr = err;
      } finally {
        await failPool.end().catch(() => undefined);
      }
      expect(cmdErr).toBeDefined();
      const errMsg = String((cmdErr as Error)?.message ?? '');
      const errStack = String((cmdErr as Error)?.stack ?? '');
      const errHint = postgresAuthErrorHint(cmdErr) ?? '';
      expect(errMsg).toContain('SPANNERCG_POSTGRES_PASSWORD_CMD failed with exit code 23');
      expect(errHint).toContain('PostgreSQL dynamic password command failed');

      const pfCmdFail = await preflightPostgres(
        {
          backend: 'postgres',
          instance: 'postgres',
          database: `cg-iam-fail-${runTag}`,
          postgresUrl: passwordlessIamUrl,
        },
        {
          env: { SPANNERCG_POSTGRES_PASSWORD_CMD: failingCmd },
        }
      );
      expect(pfCmdFail.ok).toBe(false);
      await closePostgresPool(passwordlessIamUrl, {
        env: { SPANNERCG_POSTGRES_PASSWORD_CMD: failingCmd },
      });

      for (const surface of [errMsg, errStack, errHint, pfCmdFail.error ?? '', JSON.stringify(cmdErr)]) {
        expect(surface).not.toContain(canaryCmdArg);
        expect(surface).not.toContain(canaryStderr);
        expect(surface).not.toContain(tokenV1);
        expect(surface).not.toContain(tokenV2);
        expect(surface).not.toContain(tokenV3);
      }
    }, 90_000);

    it('3/3 — enforces least-privilege roles (REQ-AWS-01), zero lingering session state for PgBouncer / AWS RDS Proxy transaction pooling (REQ-AWS-02), and zero GCP egress (REQ-SEC-03)', async () => {
      // 1. Verify writer role (`pgEnv.appUrl` AND TLS cluster `writerBaseUrl`) is strictly non-superuser,
      //    non-CREATEDB, non-CREATEROLE in `pg_roles`:
      const cluster = tlsCluster!;
      const tlsWriterUrl = `${cluster.writerBaseUrl}?sslmode=verify-full&sslrootcert=${encodeURIComponent(cluster.pki.caCertPath)}`;
      const tlsReaderUrl = `${cluster.readerBaseUrl}?sslmode=verify-full&sslrootcert=${encodeURIComponent(cluster.pki.caCertPath)}`;

      const checkLeastPrivRole = async (url: string) => {
        const pool = createPostgresPool(url, { max: 1 });
        try {
          const r = await pool.query<{
            rolname: string;
            rolsuper: boolean;
            rolcreatedb: boolean;
            rolcreaterole: boolean;
          }>(
            'SELECT rolname, rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = current_user'
          );
          expect(r.rows).toHaveLength(1);
          expect(r.rows[0]!.rolsuper).toBe(false);
          expect(r.rows[0]!.rolcreatedb).toBe(false);
          expect(r.rows[0]!.rolcreaterole).toBe(false);
        } finally {
          await pool.end();
        }
      };

      await checkLeastPrivRole(tlsWriterUrl);
      await checkLeastPrivRole(tlsReaderUrl);
      if (pgEnv.canManageRoles || pgEnv.appUser !== 'cg_admin') {
        await checkLeastPrivRole(pgEnv.appUrl);
      }

      // 2. Complete full CLI `setup` -> `index` -> `sync` -> reader exploration & write-denial -> `drop-repo`
      //    under non-superuser `appUrl` with `egress-guard.cjs` + poisoned ADC + poison `gcloud` stub!
      const xdgWriter = fs.mkdtempSync(path.join(tmpRoot, 'xdg-lp-writer-'));
      const repoDir = fs.mkdtempSync(path.join(tmpRoot, 'repo-lp-'));
      const readerDir = fs.mkdtempSync(path.join(tmpRoot, 'reader-lp-'));
      const regDb = `reg-lp-${runTag}`;
      const repoId = `acme/rds-lp-${runTag}`;
      const graphDb = defaultSpannerDatabaseId(repoId);
      const regSchema = toPgRegistrySchema(regDb);
      cleanupSchemasOnPgEnv.push(graphDb, regSchema);

      const appPassword = extractPasswordFromUrl(pgEnv.appUrl);

      const execSubCli = (args: string[], cwd: string, extraEnv?: Record<string, string>) => {
        const clean: NodeJS.ProcessEnv = {};
        for (const [k, v] of Object.entries(process.env)) {
          if (
            k.startsWith('SPANNERCG_SPANNER_') ||
            k.startsWith('SPANNERCG_REGISTRY_') ||
            k === 'SPANNERCG_BACKEND' ||
            k === 'SPANNERCG_POSTGRES_URL' ||
            k === 'SPANNERCG_POSTGRES_PASSWORD_CMD' ||
            k.startsWith('PG')
          ) {
            continue;
          }
          clean[k] = v;
        }
        const existingNodeOpts = clean.NODE_OPTIONS ? `${clean.NODE_OPTIONS} ` : '';
        return execFileSync(process.execPath, [CLI_BIN, ...args], {
          cwd,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
          timeout: 120_000,
          env: {
            ...clean,
            PATH: `${poisonBinDir}${path.delimiter}${clean.PATH ?? ''}`,
            XDG_CONFIG_HOME: xdgWriter,
            APPDATA: xdgWriter,
            GOOGLE_APPLICATION_CREDENTIALS: '/nonexistent/spannercg-rds-no-adc.json',
            SPANNERCG_TELEMETRY: '0',
            SPANNERCG_NO_DAEMON: '1',
            SPANNERCG_NO_WATCH: '1',
            SPANNERCG_NO_WATCHDOG: '1',
            SPANNERCG_NO_UPDATE_CHECK: '1',
            ...(isLoopback(pgEnv.host)
              ? {
                  NODE_OPTIONS: `${existingNodeOpts}--require ${EGRESS_GUARD}`,
                  SPANNERCG_EGRESS_LOG: egressLog,
                }
              : {}),
            ...extraEnv,
          },
        });
      };

      execSubCli(
        ['setup', '--backend', 'postgres', '--postgres-url', pgEnv.appUrl, '--registry-db', regDb],
        tmpRoot
      );

      fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(repoDir, 'spannercg.json'), JSON.stringify({ repoId }));
      fs.writeFileSync(
        path.join(repoDir, 'src', 'orders.ts'),
        'export function createOrder(sku: string): string {\n  return `order:${sku}`;\n}\n'
      );
      execFileSync('git', ['init', '-q'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['add', '-A'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync(
        'git',
        ['-c', 'user.email=rds@test', '-c', 'user.name=rds', 'commit', '-qm', 'v1'],
        { cwd: repoDir, stdio: 'pipe' }
      );

      execSubCli(['index', repoDir, '--no-local-state', '--store-source'], repoDir, {
        PGPASSWORD: appPassword,
      });

      fs.writeFileSync(
        path.join(repoDir, 'src', 'orders.ts'),
        'export function createOrder(sku: string): string {\n  return `order:${sku}`;\n}\n' +
          'export function cancelOrder(id: string): boolean {\n  return id.length > 0;\n}\n'
      );
      execFileSync('git', ['add', '-A'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync(
        'git',
        ['-c', 'user.email=rds@test', '-c', 'user.name=rds', 'commit', '-qm', 'v2'],
        { cwd: repoDir, stdio: 'pipe' }
      );

      execSubCli(['sync', repoDir, '--no-local-state', '--store-source'], repoDir, {
        PGPASSWORD: appPassword,
      });

      // Verify SELECT-only `readerUrl` completes read-only exploration while failing DDL & DML writes cleanly:
      // (Uses `pgEnv.readerUrl` when `pgEnv.canManageRoles` is true, and ALSO verifies against `tlsCluster`'s
      // dedicated `cg_tls_reader` role so even single-role PgBouncer CI always exercises a real SELECT-only role!)
      const readerTarget = pgEnv.canManageRoles
        ? {
            writerUrl: pgEnv.appUrl,
            readerUrl: pgEnv.readerUrl,
            regDb,
            graphDb,
            grant: (s: string) => pgEnv.grantReaderSchemaAccess(s),
            alreadyIndexed: true,
          }
        : {
            writerUrl: tlsWriterUrl,
            readerUrl: tlsReaderUrl,
            regDb: `reg-tls-ro-${runTag}`,
            graphDb: `cg-tls-ro-${runTag}`,
            grant: (s: string) => cluster.grantReaderSchema(s),
            alreadyIndexed: false,
          };

      if (!readerTarget.alreadyIndexed) {
        const wReg = await RegistryStore.openOrCreate({
          backend: 'postgres',
          instance: 'postgres',
          database: readerTarget.regDb,
          postgresUrl: readerTarget.writerUrl,
        });
        const wGraph = await SpannerStore.create({
          backend: 'postgres',
          instance: 'postgres',
          database: readerTarget.graphDb,
          postgresUrl: readerTarget.writerUrl,
        });
        await wGraph.setMetadata('schema_version', '1');
        await wGraph.storeFileBundles([
          {
            file: {
              path: 'src/orders.ts',
              contentHash: 'h1',
              language: 'typescript',
              size: 40,
              modifiedAt: 1,
              indexedAt: 1,
              nodeCount: 1,
            },
            nodes: [
              {
                id: 'fn:cancelOrder',
                kind: 'function',
                name: 'cancelOrder',
                qualifiedName: 'orders.cancelOrder',
                filePath: 'src/orders.ts',
                language: 'typescript',
                startLine: 1,
                endLine: 3,
                startColumn: 0,
                endColumn: 1,
                updatedAt: 1,
              },
            ],
            edges: [],
            refs: [],
          },
        ]);
        await wReg.ensureRepo(repoId, { graphDatabase: readerTarget.graphDb });
        await wGraph.close();
        await wReg.close();
      }

      await readerTarget.grant(toPgRegistrySchema(readerTarget.regDb));
      await readerTarget.grant(readerTarget.graphDb);

      // Read-only exploration under `readerUrl` succeeds:
      fs.writeFileSync(path.join(readerDir, 'spannercg.json'), JSON.stringify({ repoId }));
      const savedEnv = {
        SPANNERCG_SPANNER_BACKEND: process.env.SPANNERCG_SPANNER_BACKEND,
        SPANNERCG_POSTGRES_URL: process.env.SPANNERCG_POSTGRES_URL,
        SPANNERCG_REGISTRY_DATABASE: process.env.SPANNERCG_REGISTRY_DATABASE,
      };
      process.env.SPANNERCG_SPANNER_BACKEND = 'postgres';
      process.env.SPANNERCG_POSTGRES_URL = readerTarget.readerUrl;
      process.env.SPANNERCG_REGISTRY_DATABASE = readerTarget.regDb;
      __clearAttachCachesForTests();
      try {
        const roCg = await CodeGraph.openForQueries(readerDir);
        try {
          const hits = await roCg.searchNodes('cancelOrder');
          expect(hits.some((h) => h.node.name === 'cancelOrder')).toBe(true);
        } finally {
          await roCg.close();
        }
      } finally {
        for (const [k, v] of Object.entries(savedEnv)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
        __clearAttachCachesForTests();
      }

      // DDL & DML writes under `readerUrl` MUST fail cleanly with PERMISSION_DENIED (gRPC 7 / SQLSTATE 42501):
      const roGraph = SpannerStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: readerTarget.graphDb,
        postgresUrl: readerTarget.readerUrl,
      });
      const roReg = RegistryStore.open({
        backend: 'postgres',
        instance: 'postgres',
        database: readerTarget.regDb,
        postgresUrl: readerTarget.readerUrl,
      });
      try {
        await expect(roGraph.setMetadata('tamper', '1')).rejects.toMatchObject({
          grpcCode: 7,
          sqlState: '42501',
        });
        await expect(roGraph.dropDatabase()).rejects.toMatchObject({
          grpcCode: 7,
        });
        await expect(
          roReg.ensureRepo('acme/tamper', { graphDatabase: 'cg-tamper' })
        ).rejects.toMatchObject({
          grpcCode: 7,
          sqlState: '42501',
        });
        await expect(
          SpannerStore.create({
            backend: 'postgres',
            instance: 'postgres',
            database: `cg-ro-ddl-${runTag}`,
            postgresUrl: readerTarget.readerUrl,
          })
        ).rejects.toMatchObject({
          grpcCode: 7,
          sqlState: '42501',
        });
      } finally {
        await roGraph.close();
        await roReg.close();
      }

      // Complete `drop-repo --yes` under writer `appUrl`:
      execSubCli(['drop-repo', repoId, repoDir, '--yes'], repoDir, {
        PGPASSWORD: appPassword,
      });

      // 3. Transaction-Pooler Session-State Discipline (`REQ-AWS-02`):
      //    Run a multi-operation graph + registry + job-ledger + search workload over the
      //    EXACT shared singleton `pg.Pool` (`SPANNERCG_PG_POOL_MAX=4`, zero `{ max }` option
      //    override so `PostgresGraphStore`, `PostgresRegistryStore`, and `disciplinePool`
      //    resolve the identical cacheKey!), then inspect ALL pooled connections to prove:
      //      - 0 lingering session `pg_prepared_statements`
      //      - 0 lingering session `advisory` locks in `pg_locks`
      //      - unmodified `search_path`
      const savedDiscPoolMax = process.env.SPANNERCG_PG_POOL_MAX;
      await closeAllPostgresPools();
      process.env.SPANNERCG_PG_POOL_MAX = '4';

      const discRegDb = `reg-disc-${runTag}`;
      const discGraphDb = `cg-disc-${runTag}`;
      const discRepoId = `acme/disc-${runTag}`;
      cleanupSchemasOnPgEnv.push(discGraphDb, toPgRegistrySchema(discRegDb));

      let dReg: RegistryStore | null = null;
      let dGraph: SpannerStore | null = null;

      try {
        const disciplinePool = getSharedPostgresPool(pgEnv.appUrl);
        const baselineSp = (
          await disciplinePool.query<{ sp: string }>(
            "SELECT current_setting('search_path') AS sp"
          )
        ).rows[0]!.sp;

        dReg = await RegistryStore.openOrCreate({
          backend: 'postgres',
          instance: 'postgres',
          database: discRegDb,
          postgresUrl: pgEnv.appUrl,
        });
        dGraph = await SpannerStore.create({
          backend: 'postgres',
          instance: 'postgres',
          database: discGraphDb,
          postgresUrl: pgEnv.appUrl,
        });

        // Prove stores share the EXACT same singleton `disciplinePool` (`cacheKey` `&m=4`):
        expect(getActivePostgresPoolCount()).toBe(1);
        expect(getSharedPostgresPool(pgEnv.appUrl)).toBe(disciplinePool);

        await dGraph.setMetadata('schema_version', '1');
        await dGraph.storeFileBundles([
          {
            file: {
              path: 'src/pooler.ts',
              contentHash: 'hp1',
              language: 'typescript',
              size: 120,
              modifiedAt: 10,
              indexedAt: 10,
              nodeCount: 2,
            },
            nodes: [
              {
                id: 'fn:entryA',
                kind: 'function',
                name: 'entryA',
                qualifiedName: 'pooler.entryA',
                filePath: 'src/pooler.ts',
                language: 'typescript',
                startLine: 1,
                endLine: 4,
                startColumn: 0,
                endColumn: 1,
                updatedAt: 10,
              },
              {
                id: 'fn:calleeB',
                kind: 'function',
                name: 'calleeB',
                qualifiedName: 'pooler.calleeB',
                filePath: 'src/pooler.ts',
                language: 'typescript',
                startLine: 6,
                endLine: 9,
                startColumn: 0,
                endColumn: 1,
                updatedAt: 10,
              },
            ],
            edges: [
              {
                source: 'fn:entryA',
                target: 'fn:calleeB',
                kind: 'calls',
                line: 2,
                col: 4,
                provenance: 'scip',
              },
            ],
            refs: [],
          },
        ]);
        await dGraph.putFileContents([
          {
            path: 'src/pooler.ts',
            content: 'export function entryA() { return calleeB(); }\nexport function calleeB() { return 1; }\n',
            contentHash: 'hp1',
          },
        ]);

        // Exercise `getStats` (4 concurrent queries -> populates all 4 pool slots!),
        // neighborhood CTE (`SET LOCAL statement_timeout`), FTS search, and SearchShim:
        expect((await dGraph.getStats()).nodeCount).toBe(2);
        const hood = await dGraph.gqlNeighborhoodIdsMulti(['fn:entryA'], 2);
        expect(hood).toContain('fn:calleeB');
        expect((await dGraph.searchNodes('entryA')).length).toBeGreaterThan(0);

        const savedNoShim = process.env.SPANNERCG_NO_SEARCH_SHIM;
        process.env.SPANNERCG_NO_SEARCH_SHIM = '1';
        const dGraphNoShim = SpannerStore.open({
          backend: 'postgres',
          instance: 'postgres',
          database: discGraphDb,
          postgresUrl: pgEnv.appUrl,
        });
        try {
          expect((await dGraphNoShim.searchNodes('calleeB')).length).toBeGreaterThan(0);
        } finally {
          await dGraphNoShim.close();
          if (savedNoShim === undefined) delete process.env.SPANNERCG_NO_SEARCH_SHIM;
          else process.env.SPANNERCG_NO_SEARCH_SHIM = savedNoShim;
        }

        // Exercise RegistryStore + PostgresJobLedger (`FOR NO KEY UPDATE`, `UNNEST`):
        await dReg.ensureRepo(discRepoId, { graphDatabase: discGraphDb });
        const ledger = new JobLedger(dReg);
        const claim = await ledger.claim({
          repoId: discRepoId,
          jobId: newJobId(),
          kind: 'index',
          targetSha: 'c'.repeat(40),
          artifactCarried: false,
        });
        expect(claim.claimed).toBe(true);
        if (claim.claimed) {
          await ledger.persistPlannedFiles(claim.handle, ['src/pooler.ts']);
          await ledger.transition(claim.handle, 'PENDING', 'PUSH_GRAPH', 'graph');
          await ledger.heartbeat(claim.handle);
          await ledger.transition(claim.handle, 'PUSH_GRAPH', 'PUSH_REGISTRY', 'registry');
          const symHash = createHash('sha256').update('pooler.entryA()').digest();
          await dReg.pushFileBundles(
            discRepoId,
            [
              {
                path: 'src/pooler.ts',
                fingerprint: 'fp-disc',
                defs: [
                  {
                    symbolHash: symHash,
                    symbolNorm: 'pooler.entryA',
                    symbolFull: 'pooler.entryA().',
                    nodeId: 'fn:entryA',
                    kind: 'function',
                  },
                ],
                refs: [],
              },
            ],
            [],
            { defKeys: new Map(), refKeys: new Map() }
          );
          expect((await dReg.lookupSymbol(symHash)).defs).toHaveLength(1);
          expect(
            await ledger.commitPoint(claim.handle, {
              targetSha: 'c'.repeat(40),
              artifactCarried: false,
            })
          ).toBe(true);
        }

        // Verify the exact single shared pool executed the workload (`activeCount === 1`, `totalCount >= 1`):
        expect(getActivePostgresPoolCount()).toBe(1);
        expect(disciplinePool.totalCount).toBeGreaterThanOrEqual(1);
        expect(disciplinePool.idleCount).toBe(disciplinePool.totalCount);

        // Simultaneously check out all 4 slots of `disciplinePool` (`max = 4`) so we inspect
        // EVERY pooled backend session that executed the workload:
        const clients = await Promise.all([
          disciplinePool.connect(),
          disciplinePool.connect(),
          disciplinePool.connect(),
          disciplinePool.connect(),
        ]);
        try {
          for (const client of clients) {
            const stateRes = await client.query<{
              prep_cnt: number;
              adv_cnt: number;
              sp: string;
            }>(
              `SELECT
                 (SELECT COUNT(*)::int FROM pg_prepared_statements) AS prep_cnt,
                 (SELECT COUNT(*)::int FROM pg_locks WHERE pid = pg_backend_pid() AND locktype = 'advisory') AS adv_cnt,
                 current_setting('search_path') AS sp`
            );
            const row = stateRes.rows[0]!;
            expect(row.prep_cnt).toBe(0);
            expect(row.adv_cnt).toBe(0);
            expect(row.sp).toBe(baselineSp);
            expect(row.sp).not.toContain(discGraphDb);
            expect(row.sp).not.toContain('codegraph_registry');
          }
        } finally {
          for (const c of clients) c.release();
        }
      } finally {
        await dGraph?.dropDatabase().catch(() => undefined);
        await dReg?.dropDatabase().catch(() => undefined);
        await dGraph?.close().catch(() => undefined);
        await dReg?.close().catch(() => undefined);
        await closeAllPostgresPools();
        if (savedDiscPoolMax === undefined) delete process.env.SPANNERCG_PG_POOL_MAX;
        else process.env.SPANNERCG_PG_POOL_MAX = savedDiscPoolMax;
      }

      // 4. Zero `gcloud` invocations and zero non-loopback egress violations (`REQ-SEC-03`):
      expect(fs.existsSync(gcloudMarker)).toBe(false);
      const violations = fs.existsSync(egressLog) ? fs.readFileSync(egressLog, 'utf8').trim() : '';
      expect(violations).toBe('');
    }, 180_000);
  }
);

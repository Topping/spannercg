/**
 * Fast Deterministic Verification of Phase 4 Self-Hosted & AWS RDS Deployment
 * Templates and Operational Documentation (`REQ-PAR-02`, `REQ-AWS-01..03`, `REQ-SEC-02`).
 */

import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ALLOWED_PG_SSL_MODES } from '../src/backends/postgres/pg-ident';
import {
  DEFAULT_PG_GQL_TIMEOUT_MS,
  DEFAULT_PG_UNNEST_BYTE_BUDGET,
} from '../src/backends/postgres/postgres-graph-store';
import { DEFAULT_PG_JOB_RETENTION_MS } from '../src/backends/postgres/postgres-job-ledger';
import {
  DEFAULT_PG_PASSWORD_CACHE_TTL_MS,
  DEFAULT_PG_POOL_MAX,
} from '../src/backends/postgres/pg-pool';
import { MIN_PG_SERVER_VERSION_NUM } from '../src/backends/postgres/postgres-preflight';

const ROOT_DIR = path.resolve(__dirname, '..');

function readRepoFile(relPath: string): string {
  const full = path.join(ROOT_DIR, relPath);
  expect(fs.existsSync(full), `Expected file to exist: ${relPath}`).toBe(true);
  const content = fs.readFileSync(full, 'utf-8');
  expect(content.trim().length, `Expected file to be non-empty: ${relPath}`).toBeGreaterThan(0);
  return content;
}

describe('Phase 4 PostgreSQL deployment templates & operational runbook', () => {
  const expectedFiles = [
    'deploy/docker-compose.postgres.yml',
    'deploy/postgres/init-roles.sql',
    'deploy/postgres/pgbouncer.ini',
    'deploy/postgres/.env.example',
    'deploy/aws-rds/bootstrap.sql',
    'deploy/aws-rds/iam-policy-writer.json',
    'deploy/aws-rds/iam-policy-reader.json',
    'deploy/aws-rds/rds-reference.tf',
    'POSTGRES.md',
    'docs/postgres/POSTGRES.md',
  ];

  it('ships all self-hosted Docker Compose, AWS RDS/Proxy, and operational runbook files', () => {
    for (const relPath of expectedFiles) {
      readRepoFile(relPath);
    }
  });

  it('deploy/docker-compose.postgres.yml targets PG 18, binds strictly to 127.0.0.1, and requires explicit secret injection', () => {
    const compose = readRepoFile('deploy/docker-compose.postgres.yml');
    const lines = compose.split('\n');

    // Valid YAML indentation discipline (zero tabs) and required top-level blocks
    expect(compose).not.toContain('\t');
    expect(compose).toMatch(/^services:\s*$/m);
    expect(compose).toMatch(/^ {2}postgres:\s*$/m);
    expect(compose).toMatch(/^ {2}pgbouncer:\s*$/m);
    expect(compose).toMatch(/^volumes:\s*$/m);
    expect(compose).toMatch(/^ {2}spannercg_pgdata:\s*$/m);
    expect(compose).toMatch(/^networks:\s*$/m);

    // PostgreSQL 18 default image + PgBouncer transaction pooler image + healthchecks
    expect(compose).toContain('postgres:${SPANNERCG_PG_IMAGE_TAG:-18-alpine}');
    expect(compose).toContain('edoburu/pgbouncer:v1.24.1-p0');
    expect((compose.match(/^\s+healthcheck:\s*$/gm) ?? []).length).toBe(2);
    expect(compose).toContain('pg_isready');
    expect(compose).toContain('scram-sha-256');

    // Loopback-only port bindings (never 0.0.0.0 or bare host:container port exposures)
    expect(compose).toContain('"127.0.0.1:${SPANNERCG_PG_PORT:-5432}:5432"');
    expect(compose).toContain('"127.0.0.1:${SPANNERCG_PGBOUNCER_PORT:-6432}:6432"');
    const portItemLines = lines
      .map((l) => l.trim())
      .filter((l) => l.startsWith('- "') && l.includes(':5432"') || (l.startsWith('- "') && l.includes(':6432"')));
    expect(portItemLines.length).toBe(2);
    for (const portLine of portItemLines) {
      expect(portLine.startsWith('- "127.0.0.1:')).toBe(true);
    }
    expect(compose).not.toMatch(/0\.0\.0\.0:\d+/);

    // Fail-closed password variables (`:?`), zero fallback (`:-`) defaults on any *_PASSWORD variable
    const requiredSecrets = [
      'POSTGRES_PASSWORD',
      'SPANNERCG_WRITER_PASSWORD',
      'SPANNERCG_READER_PASSWORD',
      'PGBOUNCER_AUTH_PASSWORD',
    ];
    for (const secretVar of requiredSecrets) {
      expect(compose).toMatch(new RegExp(`\\$\\{${secretVar}:\\?[^}]+\\}`));
      expect(compose).not.toMatch(new RegExp(`\\$\\{${secretVar}:-[^}]*\\}`));
    }
  });

  it('deploy/postgres/pgbouncer.ini enforces transaction pooling, SCRAM-SHA-256 auth_query, and zero hardcoded secrets', () => {
    const ini = readRepoFile('deploy/postgres/pgbouncer.ini');

    expect(ini).toMatch(/^\[databases\]\s*$/m);
    expect(ini).toMatch(/^\[pgbouncer\]\s*$/m);
    expect(ini).toMatch(/^pool_mode\s*=\s*transaction\s*$/m);
    expect(ini).toMatch(/^max_prepared_statements\s*=\s*0\s*$/m);
    expect(ini).toMatch(/^auth_type\s*=\s*scram-sha-256\s*$/m);
    expect(ini).toMatch(/^auth_user\s*=\s*spannercg_pgbouncer\s*$/m);
    expect(ini).toMatch(
      /^auth_query\s*=\s*SELECT usename, passwd FROM pgbouncer\.get_auth\(\$1\)\s*$/m
    );
    expect(ini).not.toMatch(/\bpassword\s*=/i);

    // Every non-empty, non-comment line must be a valid [section] or key = value assignment
    for (const rawLine of ini.split('\n')) {
      const line = rawLine.trim();
      if (!line || line.startsWith(';') || line.startsWith('#')) continue;
      expect(line).toMatch(/^(?:\[[a-z_]+\]|[a-z0-9_*]+\s*=.*)$/);
    }
  });

  it('deploy/postgres/.env.example uses explicit placeholders and warns against committing secrets', () => {
    const envExample = readRepoFile('deploy/postgres/.env.example');
    expect(envExample).toMatch(/NEVER COMMIT REAL PASSWORDS/i);
    for (const key of [
      'POSTGRES_PASSWORD',
      'SPANNERCG_WRITER_PASSWORD',
      'SPANNERCG_READER_PASSWORD',
      'PGBOUNCER_AUTH_PASSWORD',
    ]) {
      expect(envExample).toContain(`${key}=REPLACE_WITH_RANDOM_SECRET`);
    }
  });

  it('self-hosted and AWS RDS bootstrap SQL scripts enforce PG 18+, non-superuser roles, pg_trgm, and ALTER DEFAULT PRIVILEGES', () => {
    const selfHostedSql = readRepoFile('deploy/postgres/init-roles.sql');
    const rdsSql = readRepoFile('deploy/aws-rds/bootstrap.sql');

    for (const [label, sql] of [
      ['deploy/postgres/init-roles.sql', selfHostedSql],
      ['deploy/aws-rds/bootstrap.sql', rdsSql],
    ] as const) {
      expect(sql, label).toContain(String(MIN_PG_SERVER_VERSION_NUM));
      expect(sql, label).toContain('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
      expect(sql, label).toContain('CREATE EXTENSION IF NOT EXISTS pg_trgm');
      expect(sql, label).toContain('spannercg_writer');
      expect(sql, label).toContain('spannercg_reader');
      expect(sql, label).toMatch(/NOSUPERUSER\s+NOCREATEDB\s+NOCREATEROLE/);
      expect(sql, label).toContain('GRANT CONNECT, CREATE, TEMPORARY ON DATABASE');
      expect(sql, label).toContain('GRANT CONNECT ON DATABASE');
      expect(sql, label).toContain(
        'ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer GRANT USAGE ON SCHEMAS TO spannercg_reader'
      );
      expect(sql, label).toContain(
        'ALTER DEFAULT PRIVILEGES FOR ROLE spannercg_writer GRANT SELECT ON TABLES TO spannercg_reader'
      );
      expect(sql, label).toContain(
        'CREATE SCHEMA IF NOT EXISTS codegraph_registry AUTHORIZATION spannercg_writer'
      );
    }

    // Self-hosted PgBouncer SECURITY DEFINER hardening: never leaks superuser hashes
    expect(selfHostedSql).toContain('SET search_path = pg_catalog');
    expect(selfHostedSql).toContain('AND NOT r.rolsuper');
    expect(selfHostedSql).toContain('REVOKE ALL ON FUNCTION pgbouncer.get_auth(TEXT) FROM PUBLIC');

    // Password-binding `set_config(...)` queries MUST project `IS NOT NULL` and discard
    // psql tuple output via `\g /dev/null` so plaintext passwords NEVER echo to logs!
    for (const [label, sql] of [
      ['deploy/postgres/init-roles.sql', selfHostedSql],
      ['deploy/aws-rds/bootstrap.sql', rdsSql],
    ] as const) {
      const setConfigCalls = sql.match(/pg_catalog\.set_config\([^)]+\)/g) ?? [];
      expect(setConfigCalls.length, label).toBeGreaterThanOrEqual(4);
      for (const line of sql.split('\n')) {
        if (line.includes('pg_catalog.set_config(')) {
          expect(line, `${label}: set_config must project IS NOT NULL`).toMatch(
            /pg_catalog\.set_config\([^)]+\)\s+IS\s+NOT\s+NULL\b/
          );
        }
      }
      expect((sql.match(/^\\g\s+\/dev\/null\s*$/gm) ?? []).length, label).toBe(2);
    }

    // AWS RDS bootstrap supports BOTH Topology A (direct RDS passwordless `rds_iam`)
    // AND Topology B (RDS Proxy `SECRETS` SCRAM backend auth with `REVOKE rds_iam`),
    // and embeds zero hardcoded password literals:
    expect(rdsSql).toContain('GRANT rds_iam TO spannercg_writer');
    expect(rdsSql).toContain('GRANT rds_iam TO spannercg_reader');
    expect(rdsSql).toContain('REVOKE rds_iam FROM spannercg_writer, spannercg_reader');
    expect(rdsSql).not.toMatch(/PASSWORD\s+'[^']+'/i);
  });

  it('AWS RDS IAM policy JSON files are strictly valid and least-privilege scoped (zero wildcard resources)', () => {
    for (const [relPath, expectedRole] of [
      ['deploy/aws-rds/iam-policy-writer.json', 'spannercg_writer'],
      ['deploy/aws-rds/iam-policy-reader.json', 'spannercg_reader'],
    ] as const) {
      const raw = readRepoFile(relPath);
      const parsed = JSON.parse(raw) as {
        Version: string;
        Statement: Array<{
          Sid?: string;
          Effect: string;
          Action: string[];
          Resource: string[];
        }>;
      };
      expect(parsed.Version).toBe('2012-10-17');
      expect(Array.isArray(parsed.Statement)).toBe(true);
      expect(parsed.Statement.length).toBe(1);
      const stmt = parsed.Statement[0]!;
      expect(stmt.Effect).toBe('Allow');
      expect(stmt.Action).toEqual(['rds-db:connect']);
      expect(stmt.Resource.length).toBeGreaterThanOrEqual(1);
      for (const arn of stmt.Resource) {
        expect(arn).not.toBe('*');
        expect(arn.startsWith('arn:aws:rds-db:')).toBe(true);
        expect(arn.endsWith(`/${expectedRole}`)).toBe(true);
      }
    }
  });

  it('deploy/aws-rds/rds-reference.tf configures PostgreSQL 18, rds.force_ssl, IAM DB auth, encrypted private RDS, and RDS Proxy', () => {
    const tf = readRepoFile('deploy/aws-rds/rds-reference.tf');

    // Balanced HCL braces check
    const openBraces = (tf.match(/\{/g) ?? []).length;
    const closeBraces = (tf.match(/\}/g) ?? []).length;
    expect(openBraces).toBeGreaterThan(10);
    expect(openBraces).toBe(closeBraces);

    expect(tf).toContain('family      = "postgres18"');
    expect(tf).toContain('name         = "rds.force_ssl"');
    expect(tf).toContain('value        = "1"');
    expect(tf).toContain('iam_database_authentication_enabled = true');
    expect(tf).toContain('manage_master_user_password         = true');
    expect(tf).toContain('storage_encrypted     = true');
    expect(tf).toContain('publicly_accessible    = false');
    expect(tf).toContain('resource "aws_db_proxy" "spannercg"');
    expect(tf).toContain('require_tls            = true');
    expect(tf).toContain('iam_auth                  = "REQUIRED"');
    expect(tf).toContain('aws rds generate-db-auth-token');
    expect(tf).toContain('sslmode=verify-full');

    // Security group must permit BOTH self-ingress AND self-egress on TCP 5432 so
    // AWS RDS Proxy can reach the backend RDS PostgreSQL instance:
    expect(tf).toMatch(
      /ingress\s*\{[^}]*from_port\s*=\s*5432[^}]*to_port\s*=\s*5432[^}]*self\s*=\s*true[^}]*\}/s
    );
    expect(tf).toMatch(
      /egress\s*\{[^}]*from_port\s*=\s*5432[^}]*to_port\s*=\s*5432[^}]*self\s*=\s*true[^}]*\}/s
    );
  });

  it('POSTGRES.md and docs/postgres/POSTGRES.md stay synchronized with implementation knobs, sslmodes, and valid file links', () => {
    const runbook = readRepoFile('POSTGRES.md');
    const docsIndex = readRepoFile('docs/postgres/POSTGRES.md');

    // Every implementation sslmode must be documented in POSTGRES.md
    for (const mode of ALLOWED_PG_SSL_MODES) {
      expect(runbook).toContain(`\`${mode}\``);
    }

    // Exact default constants from pg-pool.ts / postgres-graph-store.ts / postgres-job-ledger.ts
    expect(runbook).toContain(`\`${DEFAULT_PG_POOL_MAX}\``);
    expect(runbook).toContain(`\`${DEFAULT_PG_PASSWORD_CACHE_TTL_MS}\``);
    expect(runbook).toContain(`\`${DEFAULT_PG_UNNEST_BYTE_BUDGET}\``);
    expect(runbook).toContain(`\`${DEFAULT_PG_GQL_TIMEOUT_MS}\``);
    expect(runbook).toContain(`\`${DEFAULT_PG_JOB_RETENTION_MS}\``);

    // Every operator env var & CLI flow must be documented
    const requiredTokens = [
      'SPANNERCG_POSTGRES_URL',
      'SPANNERCG_POSTGRES_PASSWORD_CMD',
      'SPANNERCG_PG_PASSWORD_TTL_MS',
      'SPANNERCG_PG_POOL_MAX',
      'SPANNERCG_PG_UNNEST_MAX_BYTES',
      'SPANNERCG_PG_GQL_TIMEOUT_MS',
      'SPANNERCG_PG_JOB_RETENTION_MS',
      'SPANNERCG_JOB_TTL_MS',
      'SPANNERCG_NO_SEARCH_SHIM',
      'SPANNERCG_REGISTRY_DATABASE',
      'PGPASSWORD',
      'PGSSLROOTCERT',
      'PGSSLMODE',
      'aws rds generate-db-auth-token',
      'spannercg setup --backend postgres',
      'spannercg connect --backend postgres',
      'spannercg drop-repo',
      'pg_dump',
      'pool_mode = transaction',
    ];
    for (const token of requiredTokens) {
      expect(runbook).toContain(token);
    }

    // Verify every relative file link in POSTGRES.md and docs/postgres/POSTGRES.md resolves
    for (const [docRel, content] of [
      ['POSTGRES.md', runbook],
      ['docs/postgres/POSTGRES.md', docsIndex],
    ] as const) {
      const baseDir = path.dirname(path.join(ROOT_DIR, docRel));
      for (const m of content.matchAll(/\]\(([^)#]+)(?:#[^)]*)?\)/g)) {
        const target = (m[1] ?? '').trim();
        if (!target || /^[a-z]+:\/\//i.test(target)) continue;
        const resolved = path.resolve(baseDir, target);
        expect(
          fs.existsSync(resolved),
          `Broken Markdown link in ${docRel}: "${target}" -> ${resolved}`
        ).toBe(true);
      }
    }
  });
});

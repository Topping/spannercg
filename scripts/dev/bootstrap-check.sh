#!/usr/bin/env bash
# Workstation & AI-Agent Sandbox Readiness Checker (`Topping/spannercg` Postgres Fork)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

# Load nvm automatically in non-login shells when node isn't already on PATH
if ! command -v node >/dev/null 2>&1 && [ -s "${HOME}/.nvm/nvm.sh" ]; then
  # shellcheck disable=SC1091
  . "${HOME}/.nvm/nvm.sh"
fi

FAILURES=0
pass() { printf "  ✓ %s\n" "$1"; }
warn() { printf "  ! %s\n" "$1"; }
fail() { printf "  ✗ %s\n" "$1" >&2; FAILURES=$((FAILURES + 1)); }

echo "== SpannerCG PostgreSQL Fork Bootstrap Check =="

# 1. Native POSIX Node 22.16+ / 24 + node:sqlite
if command -v node >/dev/null 2>&1; then
  NODE_INFO="$(node -e "
    const sqliteOk = (() => { try { require('node:sqlite'); return true; } catch { return false; } })();
    console.log([process.version, process.platform, sqliteOk ? 'sqlite:ok' : 'sqlite:missing'].join(' '));
  ")"
  NODE_VER="${NODE_INFO%% *}"
  if [[ "$NODE_INFO" == *"win32"* ]]; then
    fail "Resolved Windows node.exe ($NODE_INFO) inside Linux/WSL2. Install native Linux Node 24 via nvm."
  elif [[ "$NODE_INFO" != *"sqlite:ok"* ]]; then
    fail "Node $NODE_VER lacks built-in node:sqlite (need Node >= 22.16.0 or >= 24.0.0)."
  else
    pass "Node runtime: $NODE_INFO ($(command -v node))"
  fi
else
  fail "Node.js not found. Install via nvm: nvm install 24 && nvm alias default 24"
fi

# 2. Git upstream remote hygiene
if UPSTREAM_URL="$(git remote get-url upstream 2>/dev/null)"; then
  PUSH_URL="$(git remote get-url --push upstream 2>/dev/null || true)"
  if [[ "$UPSTREAM_URL" == *"cloudspannerecosystem/spannercg"* ]] && [[ "$PUSH_URL" == "DISABLED" ]]; then
    pass "Git upstream remote: $UPSTREAM_URL (push=DISABLED)"
  else
    warn "Git upstream remote is '$UPSTREAM_URL' (push='$PUSH_URL'); expected push=DISABLED"
  fi
else
  fail "Missing 'upstream' git remote. Run: git remote add upstream https://github.com/cloudspannerecosystem/spannercg.git && git remote set-url --push upstream DISABLED && git fetch upstream main"
fi

# 3. Local PostgreSQL execution readiness (external URL or ephemeral pg_ctl)
find_pg_ctl() {
  if [ -n "${SPANNERCG_PG_BIN_DIR:-}" ] && [ -x "${SPANNERCG_PG_BIN_DIR}/pg_ctl" ]; then
    echo "${SPANNERCG_PG_BIN_DIR}/pg_ctl"
    return 0
  fi
  if command -v pg_ctl >/dev/null 2>&1; then
    command -v pg_ctl
    return 0
  fi
  if [ -d /usr/lib/postgresql ]; then
    local candidate
    candidate="$(ls -1d /usr/lib/postgresql/*/bin/pg_ctl 2>/dev/null | sort -V | tail -n 1 || true)"
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      echo "$candidate"
      return 0
    fi
  fi
  return 1
}

if [ -n "${SPANNERCG_POSTGRES_URL:-}" ]; then
  pass "PostgreSQL target configured via SPANNERCG_POSTGRES_URL"
elif PG_CTL_BIN="$(find_pg_ctl)"; then
  pass "Sandboxed ephemeral PostgreSQL ready via $PG_CTL_BIN ($("$PG_CTL_BIN" --version))"
else
  fail "Neither SPANNERCG_POSTGRES_URL nor local pg_ctl/initdb found. On Ubuntu/WSL2 run once:
       sudo apt-get update && sudo apt-get install -y postgresql postgresql-contrib"
fi

# 4. Optional GitHub Actions fork workflow check
if [ "${1:-}" = "--check-gh" ] && command -v gh >/dev/null 2>&1; then
  NIGHTLY_STATE="$(gh api repos/Topping/spannercg/actions/workflows --jq '.workflows[] | select(.path == ".github/workflows/nightly-omni.yml") | .state' 2>/dev/null || true)"
  if [ "$NIGHTLY_STATE" = "active" ]; then
    warn "Upstream Nightly Omni Soak workflow is active on Topping/spannercg. Disable with: gh workflow disable nightly-omni.yml --repo Topping/spannercg"
  elif [ -n "$NIGHTLY_STATE" ]; then
    pass "Nightly Omni Soak workflow state on Topping/spannercg: $NIGHTLY_STATE"
  else
    pass "GitHub Actions workflows not yet registered on Topping/spannercg (will register on first push; disable nightly-omni.yml afterwards)"
  fi
fi

if [ "$FAILURES" -gt 0 ]; then
  echo "== Bootstrap check FAILED ($FAILURES issue(s)) ==" >&2
  exit 1
fi
echo "== Bootstrap check PASSED =="

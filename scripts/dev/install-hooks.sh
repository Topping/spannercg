#!/usr/bin/env bash
# Install local pre-push git hook running `npm run verify:fork`
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HOOK_DIR="$(git -C "$ROOT" rev-parse --git-common-dir)/hooks"
mkdir -p "$HOOK_DIR"

HOOK_PATH="$HOOK_DIR/pre-push"
cat > "$HOOK_PATH" <<'HOOK'
#!/usr/bin/env bash
set -euo pipefail

if ! command -v node >/dev/null 2>&1 && [ -s "${HOME}/.nvm/nvm.sh" ]; then
  # shellcheck disable=SC1091
  . "${HOME}/.nvm/nvm.sh"
fi

echo "[pre-push] Running mandatory fork verification gate (npm run verify:fork)..."
npm run verify:fork
HOOK

chmod +x "$HOOK_PATH"
echo "Installed pre-push verification hook at $HOOK_PATH"

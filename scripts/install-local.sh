#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_BIN="${HOME}/.local/bin"
USER_APPS="${HOME}/Applications"
LAUNCH_AGENT_DOMAIN="gui/$(id -u)"
LAUNCH_AGENT_LABEL="dev.mcppulse.daemon"

echo "==> 1/5 Building Rust release binaries (mcp-pulsed, mcp-pulse-broker, mcp-pulse)..."
RUSTFLAGS="-D warnings" cargo build --release --workspace --locked --manifest-path "$REPO_ROOT/Cargo.toml"

echo "==> 2/5 Bundling MCPPulse.app (inside-out signing + helpers-manifest.json)..."
"$REPO_ROOT/scripts/bundle-macos.sh" --skip-rust-build

echo "==> 3/5 Stopping existing MCPPulse / daemon cleanly and installing helpers to $LOCAL_BIN..."
if pgrep -x MCPPulse >/dev/null 2>&1; then
  echo "    Stopping existing MCPPulse.app before upgrade..."
  osascript -e 'tell application id "dev.mcppulse.app" to quit' >/dev/null 2>&1 || true
  for _ in {1..10}; do
    pgrep -x MCPPulse >/dev/null 2>&1 || break
    sleep 0.2
  done
  if pgrep -x MCPPulse >/dev/null 2>&1; then
    pkill -x MCPPulse || true
    sleep 0.5
  fi
fi
launchctl bootout "${LAUNCH_AGENT_DOMAIN}/${LAUNCH_AGENT_LABEL}" >/dev/null 2>&1 || true

mkdir -p "$LOCAL_BIN"
APP_HELPERS="$REPO_ROOT/dist/MCPPulse.app/Contents/Helpers"
install -m 0755 "$APP_HELPERS/mcp-pulsed" "$LOCAL_BIN/mcp-pulsed"
install -m 0755 "$APP_HELPERS/mcp-pulse-broker" "$LOCAL_BIN/mcp-pulse-broker"
install -m 0755 "$APP_HELPERS/mcp-pulse" "$LOCAL_BIN/mcp-pulse"

echo "==> 4/5 Installing MCPPulse.app to $USER_APPS and verifying inside-out signatures..."
mkdir -p "$USER_APPS"
rm -rf "$USER_APPS/MCPPulse.app"
ditto "$REPO_ROOT/dist/MCPPulse.app" "$USER_APPS/MCPPulse.app"
codesign --verify --strict "$USER_APPS/MCPPulse.app/Contents/Helpers/mcp-pulsed"
codesign --verify --strict "$USER_APPS/MCPPulse.app/Contents/Helpers/mcp-pulse-broker"
codesign --verify --strict "$USER_APPS/MCPPulse.app/Contents/Helpers/mcp-pulse"
codesign --verify --strict "$USER_APPS/MCPPulse.app"

echo "==> 5/5 Installing LaunchAgent ($LAUNCH_AGENT_LABEL) and Agent Skill..."
"$LOCAL_BIN/mcp-pulse" daemon install

for skill_root in "${HOME}/.gemini/config/skills" "${HOME}/.config/opencode/skills"; do
  if [[ -d "$skill_root" ]]; then
    mkdir -p "$skill_root/mcp-pulse"
    cp "$REPO_ROOT/skills/mcp-pulse/SKILL.md" "$skill_root/mcp-pulse/SKILL.md"
    echo "    Installed skill -> $skill_root/mcp-pulse/SKILL.md"
  fi
done

echo ""
echo "MCP Pulse installed successfully!"
echo "  - CLI:    $LOCAL_BIN/mcp-pulse status --compact"
echo "  - Broker: $LOCAL_BIN/mcp-pulse-broker (supervised by mcp-pulsed)"
echo "  - Daemon: $LOCAL_BIN/mcp-pulse daemon status"
echo "  - App:    open \"$USER_APPS/MCPPulse.app\""

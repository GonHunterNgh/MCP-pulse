#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UI_DIR="$REPO_ROOT/apps/macos-ui"
DIST_DIR="$REPO_ROOT/dist"
APP_BUNDLE="$DIST_DIR/MCPPulse.app"
HELPERS_DIR="$APP_BUNDLE/Contents/Helpers"
RUST_RELEASE_DIR="$REPO_ROOT/target/release"
APP_VERSION="${MCP_PULSE_VERSION:-2.2.0}"
SKIP_RUST_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-rust-build)
      SKIP_RUST_BUILD=1
      shift
      ;;
    --version)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --version requires a value" >&2
        exit 2
      fi
      APP_VERSION="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--skip-rust-build] [--version <semver>]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$SKIP_RUST_BUILD" -eq 0 ]]; then
  echo "==> Building Rust release binaries (mcp-pulsed, mcp-pulse-broker, mcp-pulse)..."
  RUSTFLAGS="-D warnings" cargo build --release --workspace --locked --manifest-path "$REPO_ROOT/Cargo.toml"
else
  echo "==> Skipping Rust release build (--skip-rust-build)..."
fi

HELPERS=(mcp-pulsed mcp-pulse-broker mcp-pulse)
for bin in "${HELPERS[@]}"; do
  if [[ ! -x "$RUST_RELEASE_DIR/$bin" ]]; then
    echo "ERROR: Rust release binary not found at $RUST_RELEASE_DIR/$bin" >&2
    exit 1
  fi
done

echo "==> Building MCPPulse SwiftUI release binary..."
swift build -c release --package-path "$UI_DIR" -Xswiftc -warnings-as-errors

BIN_PATH="$UI_DIR/.build/release/MCPPulse"
if [[ ! -x "$BIN_PATH" ]]; then
  ALT_BIN_DIR="$(swift build -c release --package-path "$UI_DIR" --show-bin-path 2>/dev/null || true)"
  if [[ -n "$ALT_BIN_DIR" && -x "$ALT_BIN_DIR/MCPPulse" ]]; then
    BIN_PATH="$ALT_BIN_DIR/MCPPulse"
  fi
fi
if [[ ! -x "$BIN_PATH" ]]; then
  echo "ERROR: Release binary not found at $BIN_PATH" >&2
  exit 1
fi

echo "==> Assembling $APP_BUNDLE (v${APP_VERSION})..."
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources" "$HELPERS_DIR"

install -m 0755 "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/MCPPulse"
cp "$UI_DIR/Resources/Info.plist.template" "$APP_BUNDLE/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${APP_VERSION}" "$APP_BUNDLE/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier dev.mcppulse.app" "$APP_BUNDLE/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :LSUIElement true" "$APP_BUNDLE/Contents/Info.plist"

for bin in "${HELPERS[@]}"; do
  install -m 0755 "$RUST_RELEASE_DIR/$bin" "$HELPERS_DIR/$bin"
done

echo "==> Inside-out ad-hoc code signing (helpers -> manifest -> main binary -> .app)..."
codesign --force --sign - "$HELPERS_DIR/mcp-pulsed"
codesign --force --sign - "$HELPERS_DIR/mcp-pulse-broker"
codesign --force --sign - "$HELPERS_DIR/mcp-pulse"

SHA_PULSED="$(shasum -a 256 "$HELPERS_DIR/mcp-pulsed" | awk '{print $1}')"
SHA_BROKER="$(shasum -a 256 "$HELPERS_DIR/mcp-pulse-broker" | awk '{print $1}')"
SHA_CLI="$(shasum -a 256 "$HELPERS_DIR/mcp-pulse" | awk '{print $1}')"
BUILD_TS="$(date -u +%s)"

cat > "$HELPERS_DIR/helpers-manifest.json" <<EOF
{
  "schema_version": 1,
  "app_version": "${APP_VERSION}",
  "build_timestamp": ${BUILD_TS},
  "sha256": {
    "mcp-pulsed": "${SHA_PULSED}",
    "mcp-pulse-broker": "${SHA_BROKER}",
    "mcp-pulse": "${SHA_CLI}"
  }
}
EOF
chmod 0644 "$HELPERS_DIR/helpers-manifest.json"
codesign --force --sign - "$HELPERS_DIR/helpers-manifest.json"

codesign --force --sign - --identifier "dev.mcppulse.app" "$APP_BUNDLE/Contents/MacOS/MCPPulse"
codesign --force --sign - --identifier "dev.mcppulse.app" "$APP_BUNDLE"

echo "==> Verifying strict inside-out signatures..."
codesign --verify --strict --verbose=2 "$HELPERS_DIR/mcp-pulsed"
codesign --verify --strict --verbose=2 "$HELPERS_DIR/mcp-pulse-broker"
codesign --verify --strict --verbose=2 "$HELPERS_DIR/mcp-pulse"
codesign --verify --strict --verbose=2 "$HELPERS_DIR/helpers-manifest.json"
codesign --verify --strict --verbose=2 "$APP_BUNDLE"

echo "==> Bundle ready: $APP_BUNDLE"
du -sh "$APP_BUNDLE"

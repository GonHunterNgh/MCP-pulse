#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
APP_BUNDLE="$DIST_DIR/MCPPulse.app"

"$REPO_ROOT/scripts/bundle-macos.sh" "$@"

MANIFEST="$APP_BUNDLE/Contents/Helpers/helpers-manifest.json"
if [[ ! -f "$MANIFEST" ]]; then
  echo "ERROR: Missing helpers-manifest.json at $MANIFEST" >&2
  exit 1
fi

VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["app_version"])' "$MANIFEST")"
ZIP_NAME="MCPPulse-v${VERSION}-macos-arm64.zip"
ZIP_PATH="$DIST_DIR/$ZIP_NAME"

echo "==> Packaging $ZIP_PATH with ditto..."
rm -f "$ZIP_PATH" "$DIST_DIR/SHA256SUMS.txt"
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

echo "==> Generating SHA256SUMS.txt..."
(
  cd "$DIST_DIR"
  shasum -a 256 "$ZIP_NAME" > SHA256SUMS.txt
  shasum -a 256 -c SHA256SUMS.txt
)

echo "==> Running release archive self-check (ditto unzip +x & manifest SHA-256)..."
TMP_VERIFY="$(mktemp -d)"
trap 'rm -rf "$TMP_VERIFY"' EXIT

ditto -x -k "$ZIP_PATH" "$TMP_VERIFY"

UNZIPPED_APP="$TMP_VERIFY/MCPPulse.app"
REQUIRED_BINS=(
  "$UNZIPPED_APP/Contents/MacOS/MCPPulse"
  "$UNZIPPED_APP/Contents/Helpers/mcp-pulsed"
  "$UNZIPPED_APP/Contents/Helpers/mcp-pulse-broker"
  "$UNZIPPED_APP/Contents/Helpers/mcp-pulse"
)

for bin in "${REQUIRED_BINS[@]}"; do
  if [[ ! -x "$bin" ]]; then
    echo "ERROR: Missing or non-executable binary in release archive: $bin" >&2
    exit 1
  fi
done

UNZIPPED_MANIFEST="$UNZIPPED_APP/Contents/Helpers/helpers-manifest.json"
if [[ ! -f "$UNZIPPED_MANIFEST" ]]; then
  echo "ERROR: Missing helpers-manifest.json in unzipped bundle" >&2
  exit 1
fi

python3 - "$UNZIPPED_MANIFEST" "$UNZIPPED_APP/Contents/Helpers" "$VERSION" <<'PY'
import hashlib
import json
import pathlib
import sys

manifest_path = pathlib.Path(sys.argv[1])
helpers_dir = pathlib.Path(sys.argv[2])
expected_version = sys.argv[3]

data = json.loads(manifest_path.read_text(encoding="utf-8"))
if data.get("schema_version") != 1:
    raise SystemExit(f"Unexpected schema_version: {data.get('schema_version')}")
if data.get("app_version") != expected_version:
    raise SystemExit(f"Unexpected app_version: {data.get('app_version')} != {expected_version}")

sha_map = data.get("sha256", {})
for name in ("mcp-pulsed", "mcp-pulse-broker", "mcp-pulse"):
    binary = helpers_dir / name
    actual = hashlib.sha256(binary.read_bytes()).hexdigest()
    expected = sha_map.get(name)
    if actual != expected:
        raise SystemExit(f"SHA-256 mismatch for {name}: expected {expected}, got {actual}")

print("Verified helpers-manifest.json schema and SHA-256 parity for all 3 helpers.")
PY

codesign --verify --strict --verbose=2 "$UNZIPPED_APP/Contents/Helpers/mcp-pulsed"
codesign --verify --strict --verbose=2 "$UNZIPPED_APP/Contents/Helpers/mcp-pulse-broker"
codesign --verify --strict --verbose=2 "$UNZIPPED_APP/Contents/Helpers/mcp-pulse"
codesign --verify --strict --verbose=2 "$UNZIPPED_APP"

echo "==> Release archive verified:"
ls -lh "$ZIP_PATH" "$DIST_DIR/SHA256SUMS.txt"

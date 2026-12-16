#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
APP_BUNDLE="$DIST_DIR/MCPPulse.app"

SIGNED_MODE=0
BUNDLE_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --signed)
      SIGNED_MODE=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--signed] [--skip-rust-build] [--version <semver>] [--sign-identity <identity>]"
      exit 0
      ;;
    *)
      BUNDLE_ARGS+=("$1")
      shift
      ;;
  esac
done

TEAM_ID="${MCPPULSE_APPLE_TEAM_ID:-}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
if [[ "$SIGNED_MODE" -eq 1 ]]; then
  if [[ "$SIGN_IDENTITY" == "-" || -z "$SIGN_IDENTITY" ]]; then
    echo "ERROR: --signed requires a non-adhoc SIGN_IDENTITY environment variable" >&2
    exit 2
  fi
  if [[ ! "$TEAM_ID" =~ ^[A-Za-z0-9]{10}$ ]]; then
    echo "ERROR: --signed requires a valid 10-character alphanumeric MCPPULSE_APPLE_TEAM_ID" >&2
    exit 2
  fi
fi

if [[ ${#BUNDLE_ARGS[@]} -gt 0 ]]; then
  "$REPO_ROOT/scripts/bundle-macos.sh" "${BUNDLE_ARGS[@]}"
else
  "$REPO_ROOT/scripts/bundle-macos.sh"
fi

MANIFEST="$APP_BUNDLE/Contents/Helpers/helpers-manifest.json"
if [[ ! -f "$MANIFEST" ]]; then
  echo "ERROR: Missing helpers-manifest.json at $MANIFEST" >&2
  exit 1
fi

VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["app_version"])' "$MANIFEST")"
ZIP_NAME="MCPPulse-v${VERSION}-macos-arm64.zip"
ZIP_PATH="$DIST_DIR/$ZIP_NAME"

verify_identifier() {
  local target="$1"
  local expected_id="$2"
  local info
  info="$(codesign -dvv "$target" 2>&1)"
  if ! printf '%s\n' "$info" | grep -qx "Identifier=${expected_id}"; then
    echo "ERROR: Unexpected signing Identifier for $target (expected ${expected_id})" >&2
    printf '%s\n' "$info" >&2
    exit 1
  fi
}

verify_entitlements_allowlist() {
  local target="$1"
  local ent_xml
  ent_xml="$(codesign -d --entitlements - --xml "$target" 2>/dev/null || true)"
  python3 - "$target" "$ent_xml" <<'PY'
import plistlib
import sys

target = sys.argv[1]
raw_xml = sys.argv[2].strip()
if not raw_xml:
    sys.exit(0)

data = plistlib.loads(raw_xml.encode("utf-8"))
if not isinstance(data, dict):
    raise SystemExit(f"ERROR: Entitlements for {target} did not parse to a dict")

forbidden = {
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-unsigned-executable-memory",
}
allowed = set()

for k, v in data.items():
    if k in forbidden:
        raise SystemExit(f"ERROR: Forbidden entitlement {k}={v!r} present on {target}")
    if k not in allowed:
        raise SystemExit(f"ERROR: Unapproved entitlement {k}={v!r} present on {target}")
PY
}

verify_signed_target() {
  local target="$1"
  local role="$2"
  local expected_id="dev.mcppulse.${role}"
  local dr="identifier \"${expected_id}\" and anchor apple generic and certificate leaf[subject.OU] = \"${TEAM_ID}\""

  codesign --verify --strict --deep -R="$dr" "$target"

  local info
  info="$(codesign -dvv "$target" 2>&1)"
  if ! printf '%s\n' "$info" | grep -qx "Identifier=${expected_id}"; then
    echo "ERROR: Identifier mismatch for $target (expected ${expected_id})" >&2
    printf '%s\n' "$info" >&2
    exit 1
  fi
  if ! printf '%s\n' "$info" | grep -qx "TeamIdentifier=${TEAM_ID}"; then
    echo "ERROR: TeamIdentifier mismatch for $target (expected ${TEAM_ID})" >&2
    printf '%s\n' "$info" >&2
    exit 1
  fi
  if ! printf '%s\n' "$info" | grep -qE "CodeDirectory .*flags=0x[0-9a-fA-F]+\(runtime\)"; then
    echo "ERROR: Hardened runtime flag missing on $target" >&2
    printf '%s\n' "$info" >&2
    exit 1
  fi

  verify_entitlements_allowlist "$target"
}

verify_build_info() {
  local bin="$1"
  local out
  out="$("$bin" --build-info)"
  python3 - "$bin" "$out" "$TEAM_ID" <<'PY'
import json
import sys

bin_path, raw_out, expected_team = sys.argv[1], sys.argv[2], sys.argv[3]
data = json.loads(raw_out)
if data.get("signing_mode") != "release-codesign":
    raise SystemExit(f"ERROR: {bin_path} --build-info signing_mode={data.get('signing_mode')!r} != 'release-codesign'")
if data.get("embedded_team_id") != expected_team:
    raise SystemExit(f"ERROR: {bin_path} --build-info embedded_team_id={data.get('embedded_team_id')!r} != {expected_team!r}")
PY
}

verify_bundle_tree() {
  local bundle="$1"
  local required_bins=(
    "$bundle/Contents/MacOS/MCPPulse"
    "$bundle/Contents/Helpers/mcp-pulsed"
    "$bundle/Contents/Helpers/mcp-pulse-broker"
    "$bundle/Contents/Helpers/mcp-pulse"
  )

  local archs file_info
  for bin in "${required_bins[@]}"; do
    if [[ ! -x "$bin" ]]; then
      echo "ERROR: Missing or non-executable binary in bundle: $bin" >&2
      exit 1
    fi
    archs="$(lipo -archs "$bin" 2>/dev/null || true)"
    if [[ -n "$archs" ]]; then
      case " $archs " in
        *" arm64 "*) ;;
        *)
          echo "ERROR: Expected arm64 binary for $bin (got lipo -archs='$archs')" >&2
          exit 1
          ;;
      esac
    else
      file_info="$(file -b "$bin" 2>/dev/null || true)"
      case "$file_info" in
        *Mach-O*arm64*) ;;
        *)
          echo "ERROR: Expected arm64 Mach-O binary for $bin (got '$file_info')" >&2
          exit 1
          ;;
      esac
    fi
  done

  local bundle_manifest="$bundle/Contents/Helpers/helpers-manifest.json"
  if [[ ! -f "$bundle_manifest" ]]; then
    echo "ERROR: Missing helpers-manifest.json in bundle: $bundle_manifest" >&2
    exit 1
  fi

  python3 - "$bundle_manifest" "$bundle/Contents/Helpers" "$VERSION" <<'PY'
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

  if [[ "$SIGNED_MODE" -eq 1 ]]; then
    echo "==> Running strict post-sign release gate assertions..."
    verify_signed_target "$bundle/Contents/Helpers/mcp-pulsed" "daemon"
    verify_signed_target "$bundle/Contents/Helpers/mcp-pulse-broker" "broker"
    verify_signed_target "$bundle/Contents/Helpers/mcp-pulse" "cli"
    verify_signed_target "$bundle/Contents/MacOS/MCPPulse" "app"
    verify_signed_target "$bundle" "app"

    verify_build_info "$bundle/Contents/Helpers/mcp-pulsed"
    verify_build_info "$bundle/Contents/Helpers/mcp-pulse-broker"
    verify_build_info "$bundle/Contents/Helpers/mcp-pulse"

    spctl --assess --type execute --verbose=2 "$bundle"
  else
    codesign --verify --strict --verbose=2 "$bundle/Contents/Helpers/mcp-pulsed"
    codesign --verify --strict --verbose=2 "$bundle/Contents/Helpers/mcp-pulse-broker"
    codesign --verify --strict --verbose=2 "$bundle/Contents/Helpers/mcp-pulse"
    codesign --verify --strict --verbose=2 "$bundle"
    verify_identifier "$bundle/Contents/Helpers/mcp-pulsed" "dev.mcppulse.daemon"
    verify_identifier "$bundle/Contents/Helpers/mcp-pulse-broker" "dev.mcppulse.broker"
    verify_identifier "$bundle/Contents/Helpers/mcp-pulse" "dev.mcppulse.cli"
    verify_identifier "$bundle" "dev.mcppulse.app"
  fi
}

if [[ "$SIGNED_MODE" -eq 1 && -n "${APPLE_NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
  echo "==> Submitting signed bundle for Apple notarization and stapling..."
  TMP_NOTARY_ZIP="$(mktemp -u "${TMPDIR:-/tmp}/mcppulse-notary.XXXXXX.zip")"
  trap 'rm -f "$TMP_NOTARY_ZIP"' EXIT
  ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$TMP_NOTARY_ZIP"
  xcrun notarytool submit "$TMP_NOTARY_ZIP" --keychain-profile "$APPLE_NOTARY_KEYCHAIN_PROFILE" --wait
  xcrun stapler staple "$APP_BUNDLE"
  rm -f "$TMP_NOTARY_ZIP"
  trap - EXIT
fi

echo "==> Packaging $ZIP_PATH with ditto..."
rm -f "$ZIP_PATH" "$DIST_DIR/SHA256SUMS.txt"
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

echo "==> Running release archive self-check (ditto unzip +x, manifest SHA-256, codesign assertions)..."
TMP_VERIFY="$(mktemp -d)"
trap 'rm -rf "$TMP_VERIFY"' EXIT

ditto -x -k "$ZIP_PATH" "$TMP_VERIFY"
verify_bundle_tree "$TMP_VERIFY/MCPPulse.app"

echo "==> Generating final SHA256SUMS.txt..."
(
  cd "$DIST_DIR"
  shasum -a 256 "$ZIP_NAME" > SHA256SUMS.txt
  shasum -a 256 -c SHA256SUMS.txt
)

echo "==> Release archive verified:"
ls -lh "$ZIP_PATH" "$DIST_DIR/SHA256SUMS.txt"

#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXPECTED_VERSION=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --expected-version)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "ERROR: --expected-version requires a non-empty semver value" >&2
        exit 2
      fi
      EXPECTED_VERSION="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--expected-version <semver>]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

python3 - "$REPO_ROOT" "$EXPECTED_VERSION" <<'PY'
import difflib
import os
import pathlib
import re
import sys

repo_root = pathlib.Path(sys.argv[1])
override_version = sys.argv[2].strip()

cargo_toml = repo_root / "Cargo.toml"
if not cargo_toml.is_file():
    raise SystemExit(f"ERROR: Missing {cargo_toml}")


def read_workspace_version(toml_text: str) -> str:
    in_ws_pkg = False
    for raw_line in toml_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            in_ws_pkg = line == "[workspace.package]"
            continue
        if in_ws_pkg:
            m = re.match(r'^version\s*=\s*"([^"]+)"$', line)
            if m:
                return m.group(1)
    raise SystemExit("ERROR: Could not find [workspace.package] version in Cargo.toml")


cargo_version = read_workspace_version(cargo_toml.read_text(encoding="utf-8"))
expected_version = override_version or cargo_version

readme_en_path = repo_root / "README.md"
readme_vi_path = repo_root / "README.vi.md"
for path in (readme_en_path, readme_vi_path):
    if not path.is_file():
        raise SystemExit(f"ERROR: Missing required doc file: {path}")

readme_en = readme_en_path.read_text(encoding="utf-8")
readme_vi = readme_vi_path.read_text(encoding="utf-8")

section_re = re.compile(r"<!--\s*section:([a-z0-9-]+)\s*-->")
en_sections = section_re.findall(readme_en)
vi_sections = section_re.findall(readme_vi)

expected_sections = [
    "header-badges",
    "platform-support",
    "why-mcp-pulse",
    "features",
    "supported-clients",
    "comparison",
    "installation",
    "cli-reference",
    "safety-model",
    "architecture",
    "troubleshooting-faq",
    "kill-switch-uninstall",
]

failures: list[str] = []

if not en_sections or not vi_sections:
    failures.append("Missing <!-- section:<id> --> markers in README.md or README.vi.md")

if en_sections != vi_sections:
    diff = "\n".join(
        difflib.unified_diff(
            en_sections,
            vi_sections,
            fromfile="README.md sections",
            tofile="README.vi.md sections",
            lineterm="",
        )
    )
    failures.append(f"Section marker parity mismatch between README.md and README.vi.md:\n{diff}")

if en_sections != expected_sections:
    diff = "\n".join(
        difflib.unified_diff(
            expected_sections,
            en_sections,
            fromfile="expected sections",
            tofile="README.md sections",
            lineterm="",
        )
    )
    failures.append(f"README.md sections do not match canonical v2.5 order:\n{diff}")

if vi_sections != expected_sections:
    diff = "\n".join(
        difflib.unified_diff(
            expected_sections,
            vi_sections,
            fromfile="expected sections",
            tofile="README.vi.md sections",
            lineterm="",
        )
    )
    failures.append(f"README.vi.md sections do not match canonical v2.5 order:\n{diff}")

archive_re = re.compile(r"MCPPulse-v([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?)-macos-arm64\.zip")
stale_phrases = (
    "sqlite schema v3",
    "sqlite v3",
    "sqlite schema v4",
    "sqlite v4",
    "sqlite schema v5",
    "sqlite v5",
    "9-client",
    "9 ai client",
    "9 total",
)

for label, text in (("README.md", readme_en), ("README.vi.md", readme_vi)):
    lowered = text.lower()
    for phrase in stale_phrases:
        if phrase in lowered:
            failures.append(
                f"{label}: contains stale reference '{phrase}' (expected SQLite v6 / 13 clients)"
            )
    if "sqlite v6" not in lowered and "sqlite schema v6" not in lowered:
        failures.append(f"{label}: missing expected SQLite v6 reference")

    found_archives = archive_re.findall(text)
    if not found_archives:
        failures.append(
            f"{label}: missing expected download archive MCPPulse-v{expected_version}-macos-arm64.zip"
        )
    for ver in found_archives:
        if ver != expected_version:
            failures.append(
                f"{label}: stale archive version MCPPulse-v{ver}-macos-arm64.zip "
                f"(expected {expected_version})"
            )

    if f"v{expected_version}" not in text:
        failures.append(f"{label}: missing version string v{expected_version}")


def extract_section(text: str, section_id: str) -> str:
    marker = f"<!-- section:{section_id} -->"
    start = text.find(marker)
    if start < 0:
        return ""
    rest = text[start + len(marker):]
    next_marker = section_re.search(rest)
    if next_marker:
        return rest[: next_marker.start()]
    return rest


cli_commands = [
    "status",
    "list",
    "apps",
    "snapshot",
    "kill",
    "clean",
    "mcp",
    "profile",
    "config",
    "review",
    "audit",
    "daemon",
    "proxy",
    "unwrap",
    "ports",
    "kill-port",
    "tools",
    "keychain",
]
kill_port_flags = [
    "--owner",
    "--expect-risk",
    "--idempotency-key",
    "--yes",
    "--immediate-kill",
    "--dry-run",
]

for label, text in (("README.md", readme_en), ("README.vi.md", readme_vi)):
    clients_sec = extract_section(text, "supported-clients")
    if "13" not in clients_sec:
        failures.append(f"{label} (supported-clients): missing 13-client count")
    for required_client in ("Gemini CLI", "VS Code Insiders", "Cline", "Roo Code"):
        if required_client not in clients_sec:
            failures.append(
                f"{label} (supported-clients): missing v2.5 client '{required_client}'"
            )

    cli_sec = extract_section(text, "cli-reference")
    for cmd in cli_commands:
        if not re.search(rf"\bmcp-pulse\s+{re.escape(cmd)}\b", cli_sec):
            failures.append(f"{label} (cli-reference): missing CLI subcommand 'mcp-pulse {cmd}'")
    for flag in kill_port_flags:
        if flag not in cli_sec:
            failures.append(f"{label} (cli-reference): missing kill-port flag '{flag}'")

skill_path = repo_root / "skills/mcp-pulse/SKILL.md"
if skill_path.is_file():
    skill_text = skill_path.read_text(encoding="utf-8")
    if f"v{expected_version}" not in skill_text:
        failures.append(f"skills/mcp-pulse/SKILL.md: missing version string v{expected_version}")
    if "13-client" not in skill_text and "13 client" not in skill_text.lower():
        failures.append("skills/mcp-pulse/SKILL.md: missing 13-client reference")

# Generic machine/personal path leak checks (assembled dynamically so CI scrub-grep never matches this script).
macos_home_prefix = "/" + "Users/"
linux_home_prefix = "/" + "home/"
scratch_marker = r"\.gemini/" + "antigravity" + "/scratch"
forbidden_regexes = [
    ("hardcoded macOS user home path", re.compile(re.escape(macos_home_prefix) + r"(?!<user>|you\b)[A-Za-z0-9._-]+/")),
    ("hardcoded Linux user home path", re.compile(re.escape(linux_home_prefix) + r"(?!<user>|you\b)[A-Za-z0-9._-]+/")),
    ("local agent scratch path", re.compile(scratch_marker, re.IGNORECASE)),
]

extra_forbidden = [
    tok.strip().lower()
    for tok in os.environ.get("DOCS_PARITY_EXTRA_FORBIDDEN", "").split(",")
    if tok.strip()
]

audit_files = [
    "README.md",
    "README.vi.md",
    "SECURITY.md",
    ".coderabbit.yaml",
    "skills/mcp-pulse/SKILL.md",
]
for rel in audit_files:
    p = repo_root / rel
    if not p.is_file():
        failures.append(f"Missing required documentation/config file: {rel}")
        continue
    content = p.read_text(encoding="utf-8")
    content_lower = content.lower()
    for desc, pat in forbidden_regexes:
        if pat.search(content):
            failures.append(f"{rel}: machine/personal path leak detected ({desc})")
    for tok in extra_forbidden:
        if tok in content_lower:
            failures.append(f"{rel}: forbidden token detected via DOCS_PARITY_EXTRA_FORBIDDEN")

if failures:
    print("Docs parity & anti-stale gate FAILED:", file=sys.stderr)
    for item in failures:
        print(f" - {item}", file=sys.stderr)
    sys.exit(1)

print(
    f"Docs parity & anti-stale gate PASSED "
    f"(expected_version={expected_version}, cargo_toml={cargo_version}, "
    f"sections={len(en_sections)}/{len(vi_sections)}, cli_commands={len(cli_commands)})."
)
PY

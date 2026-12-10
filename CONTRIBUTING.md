# Contributing to MCP Pulse

Thanks for helping improve MCP Pulse! Please read these guidelines before opening a pull request.

## Prerequisites
- **OS:** macOS 14+ (Apple Silicon / ARM64 primary target; CI runs on `macos-15`)
- **Rust:** Stable toolchain with `rustfmt` and `clippy` (`rustup component add rustfmt clippy`)
- **Swift:** Swift 6.0+ / Xcode 16+ (tested with Swift 6.4 on macOS)

## Development Setup
```bash
git clone https://github.com/GonHunterNgh/MCP-pulse.git
cd MCP-pulse
git checkout develop
```

Use feature branches off `develop` for new work, and keep pull requests focused and minimal.

## Running Tests & Quality Gates
All PRs must pass formatting, linting, Rust tests, Swift tests, the personal-path scrub check, and release packaging with zero warnings:

```bash
# 1. Rust formatting & lint
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. Rust workspace test suite (strict warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --locked --all-targets

# 3. SwiftUI & helper installer tests (strict warnings, zero external SPM deps)
swift test --package-path apps/macos-ui -Xswiftc -warnings-as-errors

# 4. Inside-out macOS .app bundle + ditto release verification
./scripts/package-release.sh
```

To test a full local installation (CLI, broker, LaunchAgent daemon, and `~/Applications/MCPPulse.app`):

```bash
./scripts/install-local.sh
```

## Open-Source Hygiene & Personal Path Scrub
- Never commit personal usernames, local workspace directories, real API keys/tokens, or private client config dumps.
- In unit/integration tests and documentation, use `$TMPDIR`, `tempfile::TempDir`, or `/Users/example` (or existing generic `/Users/dev` / `/Users/demo` fixtures).
- CI enforces a scrub-grep gate against `.github/scrub-allowlist.txt`. Do not add personal names or machine paths to the allowlist.

## Commit Conventions
Follow [Conventional Commits](https://www.conventionalcommits.org/):
- `feat(scope): ...` — new user-facing capability
- `fix(scope): ...` — bug fix
- `docs(scope): ...` — documentation updates
- `ci(scope): ...` / `chore(scope): ...` — build, packaging, CI, maintenance
- `test(scope): ...` — tests only

Common scopes: `core`, `ipc`, `broker`, `daemon`, `cli`, `ui`, `packaging`, `docs`, `ci`.

## PR Checklist
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass.
- [ ] `RUSTFLAGS="-D warnings" cargo test --workspace --locked --all-targets` passes.
- [ ] `swift test --package-path apps/macos-ui -Xswiftc -warnings-as-errors` passes.
- [ ] `./scripts/package-release.sh` succeeds (all 4 binaries executable, `helpers-manifest.json` SHA-256 verified, strict `codesign` valid).
- [ ] Zero personal paths, secrets, or unrequested edits outside task scope.
- [ ] Docs (`README.md`, `README.vi.md`, `skills/mcp-pulse/SKILL.md`) updated if CLI flags, UI flows, or client adapters changed.

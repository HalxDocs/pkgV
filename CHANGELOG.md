# Changelog

All notable changes to pkgV are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions use
[SemVer](https://semver.org/).

## [Unreleased]

### Added — deep research

- Deep decode-and-rescan extended: ROT13/Caesar brute-force (marker-gated),
  numeric character-code arrays, and reversed-token payloads.
- Anomaly engine (`internal/anomaly`): magic-vs-extension mismatches,
  double-extension disguises, system-process filename look-alikes,
  executable text files; `--deep` adds oversized lines, hidden
  zero-width/bidi Unicode, homoglyph identifiers, hardcoded IP:port
  endpoints, crypto wallet addresses, and covert-whitespace detection.
- History scanner flags executable binaries and oversized blobs
  committed to git history.
- Dormant-code research rules: env/time-gated execution, anti-debug and
  VM detection in source, DNS-exfiltration shapes, Run-key/service
  persistence installers (144 rules total).

## [1.0.2] - 2026-12-14

- Android ARM64 release binary (`pkgv-android-arm64`) for Termux phones,
  with documented mobile support boundaries (iOS/HarmonyOS unsupported).
- Browser scanner (`make wasm`, GitHub Pages): the rule engine compiled
  to WebAssembly plus a local file-picker UI — the supported path on
  iPhone/HarmonyOS browsers; files never leave the device.
- Cross-platform detonation: macOS via `sandbox-exec`, Windows via
  WSL2 + bubblewrap (Linux path unchanged); Windows whole-disk scans
  now root at the system drive.
- Docker images now stamp the release version into `pkgv version`.

## [1.0.1] - 2026-12-13

Distribution patch release (no scanner changes):

- `scripts/install-binary.sh` — one-line prebuilt-binary installer
  (no Go/git required), pinned via `PKGV_VERSION`.
- Docker image published to `ghcr.io/halxdocs/pkgv` on every tag
  (multi-arch linux/amd64+arm64), including bubblewrap + strace.
- README install section now leads with no-clone options.

## [1.0.0] - 2026-12-13

First stable release. pkgV is a read-only, single-binary supply-chain and
host-compromise scanner (Go 1.26) covering source trees in 40+ languages,
package ecosystems, binaries, archives, git history, and the local system —
without executing project code.
See the [README](README.md) and [docs/](docs/README.md) for the full tour.

### Scanners

- `repo`: declarative rule engine (136 built-in YAML rules) over every
  language; binary analysis (magic, strings, entropy, capability combos,
  PE sections); in-memory archive inspection (zip/tar/jar/wheel/nupkg/APK);
  deep decode-and-rescan (base64/hex/XOR, depth 2).
- `npm`: lifecycle scripts, typosquats, lockfile integrity/drift/phantom
  detection, `.npmrc`/`.yarnrc`, `.pnpmfile.cjs`, global packages.
- `deps`: pip/poetry, Go modules, Cargo (+ `build.rs`), Composer, Bundler,
  Maven/Gradle/sbt, NuGet, SwiftPM/CocoaPods, pub, Mix, Cabal, R, CPAN —
  with manifest↔lockfile reconciliation.
- `tools`: MCP/AI-tool configs (dangerous flags, unpinned runners, env
  secrets), VS Code tasks/trust, Claude/Codex bypasses, prompt injection.
- `system`: shell/SSH/cron/systemd/launchd/git/env/PATH/process checks;
  setuid/world-writable sweeps in full-system mode.
- `history`: every git blob ever committed, attributed `path@blob-sha`.

### Commands & output

- `scan` (`--entire-computer`/`--full-system`, `--check-osv`, `--cache`,
  `--include-binaries`), `rules` (list/explain/validate), `graph`
  (dot/mermaid/json, `--blast`, `--cycles`), `watch`, `quarantine`,
  `detonate` (bubblewrap sandbox + strace, `--install-bwrap`),
  `baseline`, `init`, `doctor`, `languages`, `scanners`, `version`.
- Formats: table, JSON, JSONL, SARIF, Markdown, CSV, CycloneDX SBOM.
- Findings carry 0–100 risk scores and capability tags; secrets redacted
  by default; baselines suppress accepted fingerprints.

### Safety

- Read-only by default; distro-trust (dpkg md5 verification) suppresses
  verified system binaries in full-system scans; OSV lookups opt-in;
  detonation isolated (PID/net namespaces, read-only host view).

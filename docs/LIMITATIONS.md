# Limitations

## Platform support

| Platform | Native binary | Scanners | Detonate | Notes |
|---|---|---|---|---|
| Linux (amd64/arm64) | ✅ release assets | all | bubblewrap ✅ | deepest system coverage (cron/systemd/proc/dpkg) |
| macOS (amd64/arm64) | ✅ | all | sandbox-exec ✅ | launchd/shell/SSH paths included |
| Windows (amd64) | ✅ `.exe` | core scanners ✅, system = env/PATH basics | via WSL2+bubblewrap | whole-computer scans root at the system drive |
| Android (ARM64) | ✅ via Termux | core scanners ✅ | ❌ (no bubblewrap/root) | sandbox-limited file access; `termux-setup-storage` for shared storage |
| iPhone/iPad | ❌ impossible (no arbitrary binaries) | browser build ✅ | ❌ | use the WebAssembly web app in Safari; files stay on-device |
| HarmonyOS phones | ❌ no standalone-binary execution | browser build ✅ | ❌ | use the web app in the system browser; native binary path does not exist today |
| Containers/CI/servers/Pi | ✅ amd64+arm64 images/binaries | all (mounted paths) | needs privileged/userns for bwrap | primary deployment targets alongside laptops |


pkgV is a fast, read-only static scanner — not an antivirus, EDR, or sandbox.

- **Pattern-based detection** can miss heavily obfuscated, encrypted, or novel malware, and can false-positive on legitimate security tooling, tests, and examples. Use baselines, `--ignore-rule`, and `--ignore-path`.
- **No execution**: pkgV intentionally never runs install scripts, MCP servers, or project code, so it cannot observe runtime behaviour.
- **Decoding is bounded**: base64/hex/XOR second-stage rescan runs to depth 2 with size caps; multi-layer or custom encodings can still evade it. Binary capability analysis is string/header based, not emulation.
- **Detonation is opt-in and isolated**: `pkgv detonate` uses bubblewrap with a read-only host view and no network by default, so analysed code can read host files but cannot write outside the copy or reach the network (unless `--allow-net`). Treat dropped-file contents as hostile.
- **Graph parsing is lockfile-based** (npm/Cargo/Composer): it reflects resolved trees, not runtime reachability, and yarn/pnpm layouts are not graphed.
- **OSV checks are opt-in** (`--check-osv`): they send dependency names+versions to osv.dev, only cover components with clean pinned versions (npm/PyPI/Go/Cargo/Composer), and go stale between database updates.
- **npm typosquatting** uses a small built-in popularity list + edit-distance/lookalike checks, not a live registry database.
- **System scanner** is heuristic (cron/systemd/shell/SSH/PATH/process indicators). A finding means "review this", not "you are compromised".
- **Home-dir AI configs** are scanned by the `tools` scanner even when the scan root is a project; use `--scanners repo` for pure-repo CI scans.
- Large text files are skipped by size cap (`--max-file-size`, default 2MiB); binaries are capped at 16MiB and archives at 64MiB when enabled, and archive entries are scanned in memory (never extracted to disk, nested depth limited). Binary detection is strings/entropy based, so packed/encrypted payloads with no readable strings can evade it.

Combine pkgV with lockfile review, dependency pinning, `npm audit`, and CI secret scanning.

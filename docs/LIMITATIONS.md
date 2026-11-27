# Limitations

pkgV is a fast, read-only static scanner — not an antivirus, EDR, or sandbox.

- **Pattern-based detection** can miss heavily obfuscated, encrypted, or novel malware, and can false-positive on legitimate security tooling, tests, and examples. Use baselines, `--ignore-rule`, and `--ignore-path`.
- **No execution**: pkgV intentionally never runs install scripts, MCP servers, or project code, so it cannot observe runtime behaviour.
- **npm typosquatting** uses a small built-in popularity list + edit-distance/lookalike checks, not a live registry database.
- **System scanner** is heuristic (cron/systemd/shell/SSH/PATH/process indicators). A finding means "review this", not "you are compromised".
- **Home-dir AI configs** are scanned by the `tools` scanner even when the scan root is a project; use `--scanners repo` for pure-repo CI scans.
- Large binaries are skipped by size cap (`--max-file-size`, default 2MiB); archives are not extracted.

Combine pkgV with lockfile review, dependency pinning, `npm audit`, and CI secret scanning.

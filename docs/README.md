# pkgV documentation

Start here. Everything else links from this index.

| Document | What it covers |
|---|---|
| [README](../README.md) | Project overview, install, quick start, feature tour |
| [CLI reference](CLI.md) | Every command and flag, generated from `--help` |
| [Configuration](CONFIGURATION.md) | `.pkgv.yaml` fields, precedence, environment variables |
| [Scanners](SCANNERS.md) | What each scanner checks, inputs, and finding taxonomy |
| [Rules](RULES.md) | Writing custom YAML detection rules |
| [Architecture](ARCHITECTURE.md) | Components, data flow, scanner contract, safety model |
| [Development](DEVELOPMENT.md) | Build/test/lint, project layout, adding scanners & rules, releasing |
| [Limitations](LIMITATIONS.md) | What pkgV cannot do, false-positive guidance |
| [Roadmap](../ROADMAP.md) | Tagged remaining work (`[P0]` … `[good-first-issue]`) |
| [Contributing](../CONTRIBUTING.md) | How to propose changes |
| [Security](../SECURITY.md) | Reporting vulnerabilities; detonation safety |
| [Changelog](../CHANGELOG.md) | Release notes by version |

## The 30-second version

```bash
pkgv scan .                                   # scan a project (all languages & deps)
pkgv scan --entire-computer                   # scan / with every scanner
pkgv scan --scanners history .                # secrets/malware in git history
pkgv scan --check-osv -f cyclonedx -o sbom.json .
pkgv watch --cache .                          # alert on new findings as files change
pkgv detonate --dir ./suspect -- npm install  # sandbox-run untrusted installs
```

Exit codes: `0` clean/below threshold · `1` findings at/above `--fail-on` · `2` error.

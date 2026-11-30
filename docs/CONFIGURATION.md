# Configuration

pkgV discovers `.pkgv.yaml` / `.pkgv.yml` / `pkgv.yaml` by walking up from the current directory, or use `--config`.

```yaml
scanners: [repo, npm, deps, tools]   # or [all]
severity: low                  # minimum reported: info|low|medium|high|critical
fail_on: high                  # exit 1 at/above this
format: table                  # table|json|jsonl|sarif|markdown|csv|cyclonedx (SBOM)
check_osv: false               # query osv.dev for dependency vulnerabilities (sends names+versions)
jobs: 0                        # 0 = NumCPU
max_file_size: 2MiB            # human sizes: KB/MB/GiB or bytes
max_findings_per_file: 500
include_hidden: true
respect_gitignore: true        # also honors .pkgvignore
redact_secrets: true
npm_global: true
include_binaries: false   # scan executables/libraries (ELF/PE/Mach-O/class/Wasm)
scan_archives: true       # inspect zip/tar/jar/wheel/nupkg/APK in memory
full_system: false        # scan / with all scanners (see --entire-computer)
exclude: ["**/*.lock"]
ignore_paths: ["examples/**"]
ignore_rules: ["obfuscation/base64-blob"]
baseline: .pkgv-baseline.json
rules: ["./custom-rules/"]
```

CLI flags override file values; environment variables (`PKGV_FORMAT`, `PKGV_FAIL_ON`, `PKGV_SEVERITY`, `PKGV_SCANNERS`) override file values, and CLI overrides env. `NO_COLOR` disables ANSI color.

Key flags (`pkgv scan --help` for all): `--full-system`/`--entire-computer`, `--include-binaries`, `--scanners`, `--all`, `--system`, `--severity/-s`, `--fail-on`, `--format/-f`, `--output/-o`, `--exclude`, `--ignore-path`, `--ignore-rule`, `--rules`, `--baseline`, `--jobs/-j`, `--max-file-size`, `--show-secrets`, `--no-npm-global`, `--no-fail`, `--list-scanners`.

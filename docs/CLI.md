# CLI reference

Generated from `--help` output of the exact binary described. Global flags (`--config`, `--no-color`, `-q/--quiet`, `-v/--verbose`) apply to every command.

Exit codes: `0` success/clean · `1` findings at/above `--fail-on` (scan) or dependency cycles found (`graph --cycles`) · `2` usage/runtime error.

## `pkgv`

```text
pkgV is a read-only supply-chain and host compromise scanner for source trees, npm projects, AI tooling, and local system configuration.

Usage:
  pkgv [command]

Available Commands:
  baseline    Record current findings as an accepted baseline
  completion  Generate the autocompletion script for the specified shell
  detonate    Run a command on untrusted code inside a bubblewrap sandbox
  doctor      Check the local environment for pkgV
  graph       Build a dependency graph from lockfiles (npm, Cargo, Composer)
  help        Help about any command
  init        Write a default .pkgv.yaml configuration
  languages   List recognized languages, file types, and ecosystems
  quarantine  Move suspect files into a hash-verified vault (and restore them)
  rules       Inspect and validate detection rules
  scan        Scan repositories and the local host for suspicious content
  scanners    List available scanners
  version     Print build information
  watch       Watch files and alert on new suspicious findings

Flags:
      --config string   path to .pkgv.yaml (default: search upward)
  -h, --help            help for pkgv
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
      --version         version for pkgv

Use "pkgv [command] --help" for more information about a command.
```

## `pkgv scan`

```text
Scan source trees, npm projects, AI tool configuration, and optional host-level persistence for malicious or suspicious indicators. The scan is read-only and never executes project code.

Usage:
  pkgv scan [path...] [flags]

Flags:
      --all                         run every scanner, including system
      --baseline string             baseline file of accepted fingerprints
      --cache                       cache per-file findings by content hash (speeds rescans and watch mode)
      --check-osv                   query osv.dev for known vulnerabilities in discovered dependencies (sends names+versions)
      --entire-computer             alias for --full-system
      --exclude strings             additional glob patterns to skip
      --exclude-hidden              skip hidden files and directories
      --fail-on string              exit 1 at or above this severity: low, medium, high, critical
  -f, --format string               output format: table, json, jsonl, sarif, markdown, csv
      --full-system                 scan the entire computer: root /, all scanners, binaries and archives
  -h, --help                        help for scan
      --ignore-path strings         glob patterns whose findings are suppressed
      --ignore-rule strings         rule IDs to suppress
      --include-binaries            scan compiled binaries (strings, entropy, known-bad indicators)
      --include-hidden              scan hidden files and directories
  -j, --jobs int                    parallel file workers (0 = CPU count)
      --list-scanners               list available scanners and exit
      --max-file-size string        maximum file size to scan (for example 2MiB)
      --max-findings-per-file int   maximum findings per file
      --no-archives                 skip archive files
      --no-binaries                 skip binary files
      --no-builtin-rules            use only rules supplied with --rules
      --no-fail                     always exit 0 when the scan completes
      --no-gitignore                do not honor .gitignore
      --no-npm-global               skip globally installed npm packages
      --no-summary                  omit the table summary
      --npm-global                  include globally installed npm packages
  -o, --output string               write the report to a file instead of stdout
      --redact-secrets              redact secret values (default)
      --rules strings               additional rule files or directories
      --scan-archives               inspect archives (zip/tar/jar/wheel/...) in memory
      --scanners strings            scanners to run (comma-separated): repo,npm,deps,tools,system,history
  -s, --severity string             minimum severity to report: info, low, medium, high, critical
      --show-secrets                print secret values instead of redacting them
      --system                      add the host system scanner

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv rules`

```text
Inspect and validate detection rules

Usage:
  pkgv rules [command]

Available Commands:
  explain     Show one rule in detail
  list        List loaded rules
  validate    Validate rule files

Flags:
  -h, --help   help for rules

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics

Use "pkgv rules [command] --help" for more information about a command.
```

## `pkgv rules list`

```text
List loaded rules

Usage:
  pkgv rules list [flags]

Flags:
      --category string    filter by category
  -h, --help               help for list
      --json               output JSON
      --no-builtin-rules   do not load built-in rules
      --rules strings      additional rule files or directories
      --severity string    filter by exact severity
      --tag string         filter by tag

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv graph`

```text
Parses package-lock.json, Cargo.lock, and composer.lock under the given paths and renders the dependency graph. Use --blast <package> to list everything that transitively depends on a package, and --cycles to detect dependency cycles.

Usage:
  pkgv graph [path...] [flags]

Flags:
      --blast string    list packages that transitively depend on this package name
      --cycles          detect and print dependency cycles (exit 1 if found)
      --format string   output format: dot|mermaid|json (default "dot")
  -h, --help            help for graph

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv quarantine`

```text
Quarantine moves files into a vault with a manifest (SHA-256, mode, reason) and verifies integrity on restore. Nothing is deleted: restore puts the exact bytes back. System directories (/usr, /etc, …) are refused unless --force-system.

Usage:
  pkgv quarantine [files...] [flags]

Flags:
      --force            overwrite existing destination on restore
      --force-system     allow quarantining system paths
  -h, --help             help for quarantine
      --list             list quarantined files
      --reason string    reason recorded in the manifest
      --restore string   restore entry by ID
      --vault string     quarantine vault directory (default ".pkgv-quarantine")

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv watch`

```text
Polls the given paths and re-scans only changed files, printing findings whose fingerprint has not been seen before. Combine with --cache for fast rescans. Ctrl+C stops.

Usage:
  pkgv watch [path...] [flags]

Flags:
      --all                         run every scanner, including system
      --baseline string             baseline file of accepted fingerprints
      --cache                       cache per-file findings by content hash (speeds rescans and watch mode)
      --check-osv                   query osv.dev for known vulnerabilities in discovered dependencies (sends names+versions)
      --entire-computer             alias for --full-system
      --exclude strings             additional glob patterns to skip
      --exclude-hidden              skip hidden files and directories
      --fail-on string              exit 1 at or above this severity: low, medium, high, critical
  -f, --format string               output format: table, json, jsonl, sarif, markdown, csv
      --full-system                 scan the entire computer: root /, all scanners, binaries and archives
  -h, --help                        help for watch
      --ignore-path strings         glob patterns whose findings are suppressed
      --ignore-rule strings         rule IDs to suppress
      --include-binaries            scan compiled binaries (strings, entropy, known-bad indicators)
      --include-hidden              scan hidden files and directories
      --interval int                poll interval in seconds (default 2)
  -j, --jobs int                    parallel file workers (0 = CPU count)
      --list-scanners               list available scanners and exit
      --max-file-size string        maximum file size to scan (for example 2MiB)
      --max-findings-per-file int   maximum findings per file
      --no-archives                 skip archive files
      --no-binaries                 skip binary files
      --no-builtin-rules            use only rules supplied with --rules
      --no-fail                     always exit 0 when the scan completes
      --no-gitignore                do not honor .gitignore
      --no-npm-global               skip globally installed npm packages
      --no-summary                  omit the table summary
      --npm-global                  include globally installed npm packages
  -o, --output string               write the report to a file instead of stdout
      --redact-secrets              redact secret values (default)
      --rules strings               additional rule files or directories
      --scan-archives               inspect archives (zip/tar/jar/wheel/...) in memory
      --scanners strings            scanners to run (comma-separated): repo,npm,deps,tools,system,history
  -s, --severity string             minimum severity to report: info, low, medium, high, critical
      --show-secrets                print secret values instead of redacting them
      --system                      add the host system scanner

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv detonate`

```text
Detonate copies a directory, runs your command on the copy inside bubblewrap (no network, fresh PID namespace, read-only host view, strace capture), then reports filesystem changes and scans anything dropped. This DOES execute the command — inside the sandbox only. Example: pkgv detonate --dir ./suspect -- npm install

Usage:
  pkgv detonate [flags] -- <command...>

Flags:
      --allow-net       allow network access inside the sandbox (default: blocked)
      --dir string      directory to copy and detonate in (default ".")
  -h, --help            help for detonate
      --install-bwrap   install bubblewrap via your package manager if missing (may prompt for sudo)
      --keep            keep the detonated work copy afterwards
      --no-trace        disable strace capture
      --timeout int     timeout in seconds (default 60)

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv doctor`

```text
Check the local environment for pkgV

Usage:
  pkgv doctor [flags]

Flags:
  -h, --help   help for doctor

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv languages`

```text
List recognized languages, file types, and ecosystems

Usage:
  pkgv languages [flags]

Flags:
  -h, --help   help for languages

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv baseline`

```text
Record current findings as an accepted baseline

Usage:
  pkgv baseline [flags]

Flags:
      --force           overwrite existing baseline
  -h, --help            help for baseline
  -o, --output string   baseline file (default .pkgv-baseline.json)

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv init`

```text
Write a default .pkgv.yaml configuration

Usage:
  pkgv init [path] [flags]

Flags:
      --force   overwrite existing config
  -h, --help    help for init

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

## `pkgv scanners`

```text
List available scanners

Usage:
  pkgv scanners [flags]

Flags:
  -h, --help   help for scanners

Global Flags:
      --config string   path to .pkgv.yaml (default: search upward)
      --no-color        disable ANSI colors
  -q, --quiet           suppress non-essential output
  -v, --verbose         verbose diagnostics
```

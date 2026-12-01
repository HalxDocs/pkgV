# Architecture

pkgV is a single Go binary. Scanning is **read-only and declarative**: files are parsed and matched against rules; project code is never executed (the one exception is the explicitly-invoked `detonate` sandbox, which runs a user-supplied command inside bubblewrap).

## Component map

```
cmd/pkgv/main.go            entry point: os.Exit(cli.Execute())
internal/
  cli/                      cobra command tree (scan, rules, graph, watch,
                            quarantine, detonate, baseline, init, doctor,
                            languages, scanners, version)
  config/                   .pkgv.yaml loading, env overlay, validation
  model/                    Finding, Report, Component, Severity,
                            risk scoring + capability taxonomy (score.go)
  rule/ + rules/            YAML rule types, validation, embedded corpus
                            loader (internal/rules/builtin/*.yaml, 136 rules)
  engine/                   regex/glob matcher over Aho-Corasick keyword
                            index + deep-decode rescan (base64/hex/XOR)
  walker/                   ignore-aware traversal (.gitignore/.pkgvignore,
                            default skip-dirs, full-system pseudo-fs skips)
  lang/                     language/ecosystem registry (40+ languages)
  archivex/                 in-memory zip/tar(gz) inspection
  binscan/                  binary magic, strings, entropy, capability
                            combos, PE section analysis
  distrotrust/              dpkg md5sums verification for system binaries
  cache/                    opt-in content-hash findings cache
  baseline/                 accepted-fingerprint baselines (0600, atomic)
  output/                   table/json/jsonl/sarif/markdown/csv/CycloneDX
  report/                   post-scan filtering + de-duplication
  osvquery/                 opt-in OSV batch vulnerability lookup
  depgraph/                 lockfile graphs, blast radius, cycle detection
  quarantine/               hash-verified vault + manifest
  detonate/                 bubblewrap runner, tree copy/diff, strace parse
  scanners/
    repo/                   every-language source + binaries + archives
    npm/                    npm manifests/lockfiles/.npmrc/global installs
    deps/                   pip/Go/Cargo/Composer/Maven/NuGet/Swift/pub/
                            Mix/Ruby/JVM/Cabal/R/CPAN manifests + lock drift
    tools/                  MCP/AI-tool configs, VS Code tasks, prompt injection
    system/                 shell/ssh/cron/systemd/launchd/git/env/PATH//proc,
                            setuid sweep in full-system mode
    history/                all git blobs ever committed (rev-list/cat-file)
```

## Data flow (`pkgv scan`)

```
roots ──► resolve config (file < env < flags)
      ──► load rules: embedded corpus (+ user --rules overrides by ID)
      ──► engine.New  (keyword automaton over enabled rules)
      ──► for each scanner: Scan(ctx, Options) -> Result{Findings, Components}
      ──► [opt-in] OSV batch query over collected Components
      ──► report.Apply (severity floor, ignore rules/paths, dedup)
      ──► baseline filter (if --baseline)
      ──► Report.Finalize (sort, fingerprints, risk scores)
      ──► output.Write (format-specific; file via -o, 0600)
      ──► exit 1 iff any finding >= --fail-on (unless --no-fail)
```

Findings are fingerprinted as `sha256(ruleID, file, snippet, message)` — stable across runs unless the matched text changes, which is what makes baselines and watch-mode "new finding" detection work.

## Scanner contract

Every scanner implements `scanner.Scanner`:

```go
type Scanner interface {
    Name() string
    Description() string
    Scan(ctx context.Context, opts Options) (Result, error)
}
```

`Options` carries roots, rule set, caps (file size/count), jobs, and feature switches (binaries, archives, full-system, cache). Scanners must be read-only, respect context cancellation, bound their work, and report per-file problems as `ScanError`s instead of failing the run. Cache-aware scanners store findings path-normalized (see `internal/scanners/repo/cache.go`).

## Rule engine

- **Types:** `regex`, `literal`, `path`/`glob` (path rules match names only).
- **Modes:** `any` (first matching pattern wins per evidence) / `all` (every pattern required, one finding at earliest match).
- **Prefilter:** rules with `keywords` are gated by an Aho-Corasick automaton over the file bytes; keywordless rules always run.
- **Gates:** `min_length`, `min_entropy` (Shannon) filter matches; `file_types` and `paths` restrict applicability.
- **Deep decode:** after a first pass, embedded base64/hex/XOR payloads are decoded (bounded count/size, depth ≤ 2) and re-scanned under virtual paths like `file!decoded:b64`.
- Rules are **data only** — regex/glob, never executable. User rules with a built-in ID override it; duplicate IDs within one load are an error.

## Safety model

- No project code execution (except explicit `detonate`, bubblewrap-isolated, network off by default).
- Secret snippets redacted by default (`--show-secrets` opts out).
- Bounded reads everywhere (file size, archive entries/bytes/nesting, object counts, copy limits); reports and vaults written `0600` atomically.
- `detonate` refuses `/` as a source tree; `quarantine` refuses system paths without `--force-system`.
- OSV lookups are opt-in and disclose names+versions to osv.dev.

## Why Go

Single static binary (no runtime deps), fast parallel walking, `embed` for the rule corpus, and structured parsers (zip/tar/PE/ELF by hand where needed) without a runtime attack surface. Minimum Go 1.26.

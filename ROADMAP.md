# Roadmap

Tagged remaining work. Tags: **priority** `[P0]` (now) → `[P3]` (someday),
and **kind** `[security]`, `[detection]`, `[performance]`, `[dx]`,
`[good-first-issue]`, `[needs-discussion]`.

Shipped already (v1.0.0): multi-language rules, npm+deps scanners,
binaries/archives, full-system scan with dpkg trust, git-history scanner,
deep-decode rescan, binary capability analysis, risk scoring, SBOM
(CycloneDX), OSV lookup, lockfile reconciliation, dep graph/blast radius,
quarantine, cache + watch, bubblewrap detonation.

## Next

### `[P1][detection]` Lockfile graph for yarn/pnpm
`[needs-discussion]` pkgV graphs npm/Cargo/Composer lockfiles only.
Yarn Berry and pnpm workspace graphs are the obvious gap; needs a bounded
YAML subset parser (no new deps preferred).

### `[P1][security]` Signed-result provenance
`[needs-discussion]` Optional signing of JSON/SARIF reports (e.g. minisign
or Sigstore-style attestations) so CI artifacts are tamper-evident.
Decide key management story first — do not half-build crypto.

### `[P1][detection]` Container image layer scanning
`[good-first-issue]` Scan OCI/Docker tarballs layer-by-layer with the
existing archive engine (per-layer attribution, whiteout handling).

### `[P2][performance]` Parallel full-disk triage
Walk-first classification so multi-GB trees skip engine work on
known-clean file types; measure against `/usr` before/after.

### `[P2][dx]` Editor integrations
`[good-first-issue]` VS Code task snippet + GitHub Action wrapper
(`uses: HalxDocs/pkgV/.github/actions/scan@v1` with SARIF upload).

### `[P2][detection]` Multi-stage decode v2
Custom-XOR dictionaries, compressed-blob recursion (gzip/zlib inside
base64), and PE/ELF import-table parsing beyond string capabilities.

### `[P2][security]` Capability-gated detonation profiles
Named bwrap profiles (`npm-install`, `pip-install`, `make`) with
per-ecosystem expected-write sets; deviations escalate severity.

### `[P3][dx]` Baseline sharing & team allowlists
Signed team baselines checked into repos, with expiry dates per entry.

### `[P3][needs-discussion]` Native file watching
Replace polling in `pkgv watch` with fsnotify if the dependency is
justified by measured latency complaints.

### `[P3][good-first-issue]` More ecosystems in `deps`
Conan/vcpkg, CocoaPods lock, rebar3/mix.lock reconciliation, Julia
Manifest drift — same pattern as existing reconcile code + tests.

## Non-goals

- Executing scanned code outside the `detonate` sandbox. Ever.
- Uploading scanned file contents/source anywhere (OSV sends only
  names+versions, opt-in).
- Removing the read-only default. Quarantine/detonate are explicit
  operator actions, never scan side effects.

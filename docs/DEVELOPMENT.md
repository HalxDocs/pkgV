# Development

## Prerequisites

- Go **1.26+** (`go version`)
- `git`, `make`
- Optional, for detonation work: `bubblewrap` + `strace` (`pkgv detonate --install-bwrap -- true` installs bwrap via your package manager)

## Build & test

```bash
make build        # ./pkgv with version ldflags
make test         # go test ./...
make vet          # go vet ./...
make lint         # vet + gofmt check
make scan         # dogfood: scan this repo (critical gate)
make install      # install to /usr/local/bin (sudo)
make release      # cross-compiled binaries in dist/ (linux/darwin/windows)
make clean
```

Single package: `go test ./internal/engine/ -run TestBase64 -v`
Single binary run: `go run ./cmd/pkgv scan --scanners repo .`

## Project layout

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full map. Short version:

- `cmd/pkgv/` — entry point only.
- `internal/cli/` — commands. New command = new file + one `AddCommand` line in `root.go`.
- `internal/scanners/<name>/` — one package per scanner (contract in `internal/scanner/scanner.go`).
- `internal/rules/builtin/*.yaml` — embedded rule corpus (one file per theme; loader rejects duplicates/invalid regex at startup, so CI `pkgv rules validate` is the gate).
- `internal/engine|walker|model|output|config|cache|baseline|...` — shared machinery; keep scanner-specific logic inside scanner packages.
- `testdata/evil|multi|clean` — fixtures. **Never** put real secrets/malware samples here; synthetic indicators only (the repo dogfood config ignores these paths).

## Adding a scanner

1. Create `internal/scanners/<name>/<name>.go` implementing `scanner.Scanner` (bounded reads, ctx-aware, errors as `ScanError`s).
2. Register the name in `scanner.Names` + `Descriptions`, `config.NormalizeScanners` ("all" list), and `internal/cli/scan.go`'s `available` map + `validateScanners`.
3. Add table-driven tests with `t.TempDir()` fixtures; assert rule IDs, not prose.
4. Document it in `docs/SCANNERS.md` and bump the count in README if user-visible.

## Adding/changing rules

Edit YAML in `internal/rules/builtin/` (see [RULES.md](RULES.md)), then:

```bash
pkgv rules validate
pkgv rules list | grep <id>
pkgv scan --scanners repo testdata/   # from /tmp so dogfood ignores don't filter fixtures
```

Rules are data: valid RE2, lowercase slash IDs, `keywords` prefilter preferred, `confidence` honest (pattern matches in tests/fixtures are real false-positive sources — check `make scan` stays clean).

## Style

- `gofmt` everything; comments explain *why*, concisely.
- Descriptive commit messages, imperative mood (`engine: decode XOR payloads…`), one logical change per commit.
- No new dependencies without discussion — the module is deliberately tiny (cobra, yaml.v3, doublestar). Parsers for PE/ELF/lockfiles are hand-rolled and bounded for a reason.
- Never execute scanned code outside `detonate`'s bubblewrap path; never add network calls except OSV (opt-in, flagged).

## Releasing

1. Land changes on `main`; CI (vet + test + build + rules validate + dogfood + fixture smokes) must be green.
2. Update `CHANGELOG.md` (`[Unreleased]` → new version section).
3. `make release VERSION=vX.Y.Z` locally to sanity-check artifacts in `dist/`.
4. Tag: `git tag -a vX.Y.Z -m "pkgV vX.Y.Z"` and `git push origin main vX.Y.Z`.
   The release workflow rebuilds via `make release` and attaches binaries + generated notes to the GitHub release. GoReleaser config (`.goreleaser.yaml`) is kept in sync for tarball packaging.

## Dogfooding

`make scan` runs pkgV on itself with the repo `.pkgv.yaml`. Detector sources intentionally contain danger strings, so that config ignores `internal/scanners/**`, `internal/binscan/**`, `internal/archivex/**`, `internal/model/**`, `internal/distrotrust/**`, `testdata/**`, `README.md`, `docs/**`, `*_test.go`, and `go.sum`. If your change adds a new detector-string-heavy package, extend that list *with a comment explaining why* — don't silence findings globally.

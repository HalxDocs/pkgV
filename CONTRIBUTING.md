# Contributing to pkgV

Thanks for helping make software supply chains safer. pkgV is a read-only
static scanner written in Go — contributions that improve detection,
reduce false positives, or harden the sandbox are all welcome.

## Getting started

```bash
git clone https://github.com/HalxDocs/pkgV && cd pkgV
make build && make test
./pkgv doctor          # environment + rules sanity check
./pkgv scan .          # dogfood scan of the repo itself
```

## Ways to contribute

- **Rules:** new YAML detections in `internal/rules/builtin/` —
  see [docs/RULES.md](docs/RULES.md). Highest value: real-world patterns
  with tests in `testdata/` and low false-positive rates.
- **Scanners:** new ecosystems/tools in `internal/scanners/`
  (contract: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)).
- **Parsers:** lockfiles, binaries, archives — bounded and fuzz-friendly.
- **Docs:** corrections and examples are PRs too.

## Ground rules

1. **Never execute scanned code** outside the bubblewrap `detonate` path.
2. **No real malware or secrets** in fixtures/tests — synthetic indicators
   only (`AKIAIOSFODNN7EXAMPLE`, `evil.example`, …).
3. Bounded everything: file sizes, entry counts, recursion, timeouts.
   An unbounded parser is a bug.
4. Keep dependencies minimal (currently: cobra, yaml.v3, doublestar).
   Propose additions in an issue first.
5. `make test vet lint` green; `make scan` (dogfood) must stay clean at
   critical. If your detector strings self-trigger, scope the dogfood
   ignore narrowly in `.pkgv.yaml` with a comment.
6. One logical change per commit; imperative messages
   (`deps: reconcile Cargo.toml against Cargo.lock`).

## Pull requests

- Branch from `main`, keep the diff focused, add tests for new behaviour.
- Describe *what* and *why*; call out false-positive trade-offs.
- CI must pass (vet, tests, rules validate, dogfood, fixture smokes).

## Reporting bugs / requesting features

Use the issue templates. For security vulnerabilities in pkgV itself,
follow [SECURITY.md](SECURITY.md) — please don't open a public issue.

By contributing you agree your work ships under the MIT license
(see [LICENSE](LICENSE)).

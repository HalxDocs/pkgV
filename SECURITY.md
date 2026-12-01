# Security policy

## Reporting a vulnerability in pkgV

Please **do not** open a public issue for security vulnerabilities in
pkgV itself (e.g. sandbox escapes in `detonate`, path traversal in
`quarantine`, or parser memory-safety bugs).

Report privately via GitHub's **"Report a vulnerability"** button on the
repository's Security tab (preferred), with:

- affected version/commit and platform
- reproduction steps or a minimal proof-of-concept (synthetic indicators
  only — no real malware or credentials)
- expected vs actual behaviour, and impact

We aim to acknowledge within 3 business days and to ship a fix or a
mitigation plan within 30 days for confirmed issues. Credit is given in
the changelog unless you prefer anonymity.

## Scope notes

- `pkgv detonate` executes untrusted commands **by design**, inside
  bubblewrap (read-only host view, PID namespace, network off by
  default). Reports that "the detonated code ran" are expected behaviour;
  escapes from the sandbox (writing outside the copied tree, reaching
  the network with `--allow-net` off, affecting host processes) are in scope.
- pkgV is a heuristic scanner, not an antivirus. False negatives against
  novel/obfuscated malware are limitations, not vulnerabilities —
  detection gaps belong in normal issues (with synthetic repros).
- `--check-osv` sends dependency names+versions to osv.dev. That's
  disclosed at runtime; it is not a vulnerability.

## Supported versions

Only the latest tagged release on `main` receives security fixes.

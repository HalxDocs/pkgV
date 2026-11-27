# Writing rules

Rules are YAML documents — one rule per document (`---` separated), in any `.yaml`/`.yml` file. Rules are data only: regex + glob, never code execution.

```yaml
id: "secrets/aws-access-key"      # lowercase, digits, - _ . /
title: "AWS access key ID"
severity: critical                # info|low|medium|high|critical
category: secrets
confidence: high                  # low|medium|high
type: regex                       # regex|literal|path|glob
pattern: "AKIA[0-9A-Z]{16}"       # Go RE2 syntax
mode: any                         # any|all (for patterns: [...])
keywords: ["AKIA"]                 # fast pre-filter; omit = always run
file_types: ["js", "py"]           # optional extension/base allowlist
paths:
  include: ["**/*.sh"]             # glob filters (doublestar)
remediation: "Rotate the key..."
tags: ["aws", "credential"]
```

Path rules use `type: path` with `paths.include` and no pattern:

```yaml
id: "persistence/env-file"
title: "Environment file present"
severity: info
category: secrets
type: path
paths:
  include: ["**/.env", "**/.env.*"]
```

Optional: `min_length`, `min_entropy` (Shannon entropy gate for secret-like rules), `flags: "i"` (regex flags `i m s U`), `description`, `message`, `references`.

Validate and inspect:

```bash
pkgv rules validate examples/custom-rules
pkgv rules list --json
pkgv rules explain secrets/aws-access-key
pkgv scan --rules examples/custom-rules .
```

A user rule with the same `id` as a built-in overrides it. Duplicate IDs within one load are an error.

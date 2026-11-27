# Writing rules

Rules are YAML documents — one rule per document (`---` separated), in any `.yaml`/`.yml` file. Rules are data only: regex + glob, never code execution.

```yaml
id: "secrets/aws-access-key"      # lowercase, digits, - _ . /
title: "AWS access key ID"
severity: critical                # info|low|medium|high|critical
category: secrets
confidence: high                  # low|medium|high

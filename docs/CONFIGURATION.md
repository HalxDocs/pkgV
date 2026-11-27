# Configuration

pkgV discovers `.pkgv.yaml` / `.pkgv.yml` / `pkgv.yaml` by walking up from the current directory, or use `--config`.

```yaml
scanners: [repo, npm, tools]   # or [all]
severity: low                  # minimum reported: info|low|medium|high|critical
fail_on: high                  # exit 1 at/above this
format: table                  # table|json|jsonl|sarif|markdown|csv
jobs: 0                        # 0 = NumCPU
max_file_size: 2MiB            # human sizes: KB/MB/GiB or bytes
max_findings_per_file: 500
include_hidden: true
respect_gitignore: true        # also honors .pkgvignore
redact_secrets: true
npm_global: true
exclude: ["**/*.lock"]
ignore_paths: ["examples/**"]
ignore_rules: ["obfuscation/base64-blob"]
baseline: .pkgv-baseline.json
rules: ["./custom-rules/"]
```

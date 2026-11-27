# Configuration

pkgV discovers `.pkgv.yaml` / `.pkgv.yml` / `pkgv.yaml` by walking up from the current directory, or use `--config`.

```yaml
scanners: [repo, npm, tools]   # or [all]
severity: low                  # minimum reported: info|low|medium|high|critical
fail_on: high                  # exit 1 at/above this
format: table                  # table|json|jsonl|sarif|markdown|csv
jobs: 0                        # 0 = NumCPU

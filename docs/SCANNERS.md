# Scanners

`pkgv scanners` lists the six scanners. Select with `--scanners repo,npm,deps,tools,system,history`, `--all`, or just rely on defaults (`repo,npm,deps,tools`).

## repo — every language, binaries, archives

- Walks roots honouring `.gitignore`/`.pkgvignore` (unless `--no-gitignore`), skipping build/vendor/cache dirs by default; in full-system mode it does **not** skip those, but skips pseudo-filesystems (`/proc`, `/sys`, `/dev`, `/run`, `/snap`).
- Text files: rule engine (136 built-in rules). See `docs/RULES.md`.
- **Binaries** (`--include-binaries`): magic detection (ELF/Mach-O/PE/class/Wasm/ar), ASCII+UTF-16 strings fed to the engine, known-bad indicators (miner pools, Meterpreter/Mimikatz, `/dev/tcp`, injection APIs), capability combos (≥3 injection APIs, network+exec, credential clusters, anti-analysis, keylogging), PE section entropy + writable/executable sections, temp-dir/setuid executable checks. In full-system mode, **dpkg-verified** binaries are trusted and skipped.
- **Archives** (default on): zip/tar/tar.gz/jar/war/ear/nupkg/whl/apk/gem inspected in memory — traversal entries, embedded scripts/binaries, credential files, nested archives; text entries are rule-scanned as `archive!entry`. Caps: 5,000 entries, 1 MiB/entry, 16 MiB total, depth 3.
- **Deep decode:** base64/hex/XOR/ROT13-Caesar/char-code/reversed-token payloads are decoded and re-scanned (depth ≤ 2).
- **Anomaly research:** filename/magic checks always run (double extensions, system-process look-alike names, binary content in text-named files, executable text files). With `--deep`: oversized lines, hidden zero-width/bidi Unicode, mixed-script homoglyph identifiers, hardcoded IP:port endpoints and wallet addresses, and covert trailing-whitespace channels.

## npm

`package.json` scripts (suspicious lifecycle detection), dependency specs (git/tarball/local/unpinned), publish config, `bin` escapes, typosquatting vs a popularity list (edit-distance + lookalike normalization), `package-lock.json` (HTTP resolved URLs, missing integrity, transitive install scripts, **root drift/phantom reconciliation**), yarn/pnpm lock HTTP tarballs, `.npmrc` (`strict-ssl=false`, HTTP registry, auth tokens, temp prefixes), `.yarnrc` unsafe HTTP, `.pnpmfile.cjs` hooks, and — with `npm_global` (default) — globally installed packages.

## deps — every other ecosystem

Manifests: pip (`requirements*.txt`, incl. PEP 508 direct URLs and Python typosquats), Pipfile/pyproject/setup.py (install-time exec), Go (`go.mod` replaces, `go.sum` drift), Cargo (`git`/`path` deps, `Cargo.lock` drift, **`build.rs` build scripts**), Composer (scripts, VCS/HTTP repos), Bundler/Gemfile (git/path/unpinned, native extensions), Maven/Gradle/sbt (HTTP repos, exec plugins, local jars), NuGet (HTTP sources, unpinned `PackageReference`), SwiftPM/CocoaPods/Carthage, pub, Mix, Cabal custom builds, R remotes, CPAN, dist-info `METADATA` typosquats. Generic checks (insecure git/HTTP/tarball URLs) run on every manifest.

## tools — AI tooling & prompt injection

Discovers MCP/editor/AI configs in project and home (`~/.claude*`, `.cursor*`, Windsurf, OpenCode, VS Code settings/tasks, Gemini, Codex TOML, Claude desktop config, …) and flags: dangerous flags (`--dangerously-skip-permissions`, `--yolo`), privileged/host-namespace Docker, unpinned `npx`/`uvx` runners, secrets in MCP `env`, auto-approve settings, VS Code `folderOpen` tasks and disabled workspace trust, Claude/Codex permission bypasses. Markdown instruction files (`AGENTS.md`, `CLAUDE.md`, Cursor rules, Copilot instructions) are checked for prompt injection: instruction override, system-prompt disclosure, exfiltration requests, hidden Unicode/HTML-comment payloads.

## system — host compromise indicators

Shell startup files (suspicious downloads, `LD_PRELOAD`, `BASH_ENV`, unsafe PATH/aliases), `~/.ssh` (`authorized_keys` forced commands, `ProxyCommand`, disabled host-key checking), cron (`@reboot`, temp paths, downloaders), systemd user services, desktop autostart, launchd plists, git config (global hooks path, URL rewrites to HTTP, suspicious sshCommand/fsmonitor/credential helpers), environment (`LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH` hijacks…), `PATH` hygiene (temp/world-writable entries, world-writable executables), and `/proc` (deleted or temp-dir executables, suspicious command lines — pkgV excludes itself). In full-system mode it also sweeps `/usr/bin`, `/sbin`, `/opt`, … for unexpected setuid binaries and world-writable executables.

## history — git archaeology

For each root inside a git repository: `git rev-list --all --objects` → `cat-file --batch-check` (blob + size filter) → bounded parallel `cat-file blob` reads → rule engine. Findings are attributed as `path@<short-blob-sha>`. Deleted files, old secrets, and removed malware are found even when HEAD is clean. Caps: 200k objects, 20k blobs (or `--max-files` via full-system cap), 16 MiB/blob. No repo → silent no-op.

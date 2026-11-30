// Package deps audits dependency manifests for every major package
// ecosystem — Python, Go, Rust, Ruby, PHP, Java, .NET, Swift, Dart,
// Elixir, and more — without installing or executing anything.
package deps

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
	"github.com/HalxDocs/pkgV/internal/walker"
)

// Scanner inspects dependency manifests across ecosystems.
type Scanner struct{}

// Name implements scanner.Scanner.
func (s Scanner) Name() string { return "deps" }

// Description implements scanner.Scanner.
func (s Scanner) Description() string {
	return "Python, Go, Rust, Ruby, PHP, Java, .NET, Swift, Dart, Elixir and other package ecosystems"
}

var manifestNames = map[string]string{
	// Python
	"requirements.txt": "pip", "requirements-dev.txt": "pip", "requirements-test.txt": "pip",
	"pipfile": "pipenv", "pipfile.lock": "pipenv", "pyproject.toml": "pep517",
	"setup.py": "setuptools", "setup.cfg": "setuptools", "poetry.lock": "poetry",
	"environment.yml": "conda", "conda-lock.yml": "conda", "pdm.lock": "pdm",
	// Go
	"go.mod": "go", "go.sum": "go",
	// Rust
	"cargo.toml": "cargo", "cargo.lock": "cargo", "build.rs": "cargo-build",
	// Ruby
	"gemfile": "bundler", "gemfile.lock": "bundler",
	// PHP
	"composer.json": "composer", "composer.lock": "composer",
	// Java / JVM
	"pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
	"settings.gradle": "gradle", "settings.gradle.kts": "gradle", "build.sbt": "sbt",
	// .NET
	"packages.config": "nuget", "nuget.config": "nuget",
	// Swift / iOS
	"package.swift": "swiftpm", "podfile": "cocoapods", "cartfile": "carthage", "cartfile.resolved": "carthage",
	// Dart
	"pubspec.yaml": "pub", "pubspec.lock": "pub",
	// Elixir / Erlang
	"mix.exs": "mix", "mix.lock": "mix", "rebar.config": "rebar3",
	// Haskell
	"cabal.project": "cabal", "stack.yaml": "stack",
	// Julia / R / Perl / Lua / Nim / Crystal / D / V
	"project.toml": "julia", "manifest.toml": "julia", "description": "r",
	"cpanfile": "cpan", "makefile.pl": "extutils", "shard.yml": "shards",
	"dub.json": "dub", "dub.sdl": "dub", "v.mod": "vpm",
	"metadata": "python-dist-info", "pkg-info": "python-dist-info",
}

// Scan implements scanner.Scanner.
func (s Scanner) Scan(ctx context.Context, opts scanner.Options) (scanner.Result, error) {
	result := scanner.Result{}
	files := discover(ctx, opts, &result)
	for _, path := range files {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		data, err := readLimited(path, maxManifestBytes)
		if err != nil {
			result.AddError(s.Name(), path, err)
			continue
		}
		result.Stats.FilesScanned++
		result.Stats.BytesScanned += int64(len(data))
		result.Findings = append(result.Findings, analyze(path, data)...)
		result.Components = append(result.Components, componentsFor(path, data)...)
	}
	return result, nil
}

const maxManifestBytes = 8 << 20

func kindOf(path string) string {
	base := strings.ToLower(filepath.Base(path))
	if kind, ok := manifestNames[base]; ok {
		return kind
	}
	switch base {
	case "metadata":
		return "python-dist-info"
	}
	if strings.HasSuffix(base, ".gemspec") {
		return "rubygems"
	}
	if strings.HasSuffix(base, ".rockspec") {
		return "luarocks"
	}
	if strings.HasSuffix(base, ".cabal") {
		return "cabal"
	}
	if strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || strings.HasSuffix(base, ".vbproj") {
		return "nuget-project"
	}
	if strings.HasSuffix(base, ".nimble") {
		return "nimble"
	}
	if strings.HasSuffix(base, ".dist-info") {
		return "python-dist-info"
	}
	// dist-info METADATA lives under a *.dist-info directory.
	if strings.Contains(filepath.ToSlash(path), ".dist-info/") && base == "metadata" {
		return "python-dist-info"
	}
	return ""
}

func interesting(path string) bool { return kindOf(path) != "" }

func discover(ctx context.Context, opts scanner.Options, result *scanner.Result) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(path string) {
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok || !interesting(path) {
			return
		}
		seen[path] = struct{}{}
		out = append(out, path)
	}
	for _, root := range opts.Roots {
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if info.Mode().IsRegular() {
			add(root)
			continue
		}
		maxSize := opts.MaxFileSize
		if maxSize < maxManifestBytes {
			maxSize = maxManifestBytes
		}
		_, _ = walker.Walk(ctx, walker.Options{
			Root:             root,
			IncludeHidden:    opts.IncludeHidden,
			RespectGitignore: opts.RespectGitignore,
			MaxFileSize:      maxSize,
			Exclude:          opts.Exclude,
			IgnorePaths:      opts.IgnorePaths,
			FullSystem:       opts.FullSystem,
			MaxFiles:         opts.MaxFiles,
		}, func(file walker.File) error {
			add(file.Path)
			return nil
		})
	}
	return out
}

func analyze(path string, data []byte) []model.Finding {
	kind := kindOf(path)
	var findings []model.Finding
	findings = append(findings, genericChecks(path, data)...)
	findings = append(findings, analyzeReconcile(path, data)...)
	switch kind {
	case "pip":
		findings = append(findings, analyzeRequirements(path, data)...)
	case "python-dist-info", "setuptools":
		findings = append(findings, analyzePythonMeta(path, data)...)
	case "go":
		findings = append(findings, analyzeGoMod(path, data)...)
	case "cargo", "cargo-build":
		findings = append(findings, analyzeCargo(path, data)...)
	case "composer":
		findings = append(findings, analyzeComposer(path, data)...)
	case "nuget":
		findings = append(findings, analyzeNugetConfig(path, data)...)
	case "nuget-project":
		findings = append(findings, analyzeCsproj(path, data)...)
	case "cabal":
		findings = append(findings, analyzeCabal(path, data)...)
	case "swiftpm", "cocoapods", "carthage":
		findings = append(findings, analyzeSwiftEtc(path, data)...)
	case "pub":
		findings = append(findings, analyzePubspec(path, data)...)
	case "mix":
		findings = append(findings, analyzeMix(path, data)...)
	case "bundler", "rubygems":
		findings = append(findings, analyzeRuby(path, data)...)
	case "maven", "gradle", "sbt":
		findings = append(findings, analyzeJVM(path, data)...)
	case "r":
		findings = append(findings, analyzeRDescription(path, data)...)
	case "cpan", "extutils":
		findings = append(findings, analyzePerl(path, data)...)
	}
	return findings
}

var (
	reHTTPURL     = regexp.MustCompile(`(?i)(url|source|repository|repo|remote|location)\s*[:=]?\s*["']?http://`)
	reGitHTTP     = regexp.MustCompile(`git\+http://|git://`)
	reTarballHTTP = regexp.MustCompile(`https?://[^\s"']+\.(tar\.gz|tgz|zip|whl|tar\.bz2|tar\.xz)`)
	reDirectGit   = regexp.MustCompile(`(?i)(git)\s*[:=]\s*["']?(https?://|git@)`)
)

func genericChecks(path string, data []byte) []model.Finding {
	var findings []model.Finding
	add := func(line int, rule string, sev model.Severity, msg string) {
		findings = append(findings, newFinding(rule, sev, path, line, msg))
	}
	for i, line := range strings.Split(string(data), "\n") {
		lower := strings.ToLower(line)
		switch {
		case reGitHTTP.MatchString(lower):
			add(i+1, "deps/insecure-git-url", model.SeverityHigh, "Dependency is fetched over an unauthenticated git transport: "+truncate(line, 140))
		case reTarballHTTP.MatchString(lower) && strings.Contains(lower, "http://"):
			add(i+1, "deps/insecure-tarball", model.SeverityHigh, "Dependency tarball is fetched over plaintext HTTP: "+truncate(line, 140))
		case reTarballHTTP.MatchString(lower):
			add(i+1, "deps/remote-tarball", model.SeverityMedium, "Dependency is fetched as a remote tarball instead of a registry version: "+truncate(line, 140))
		case reHTTPURL.MatchString(line):
			add(i+1, "deps/insecure-registry-url", model.SeverityHigh, "Manifest references a plaintext HTTP repository/URL: "+truncate(line, 140))
		case reDirectGit.MatchString(line) && strings.Contains(lower, "http"):
			add(i+1, "deps/git-dependency", model.SeverityMedium, "Dependency is fetched directly from git: "+truncate(line, 140))
		}
	}
	return findings
}

func newFinding(rule string, sev model.Severity, path string, line int, msg string) model.Finding {
	return model.Finding{
		RuleID: rule, Title: titleFor(rule), Severity: sev, Category: "deps",
		Confidence: "high", Scanner: "deps", File: filepath.ToSlash(path), Line: line, Message: msg,
	}
}

func titleFor(rule string) string {
	return strings.ReplaceAll(strings.TrimPrefix(rule, "deps/"), "-", " ")
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func readLimited(path string, max int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > max {
		// Read a prefix rather than refusing: manifests can be large.
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		buf := make([]byte, max)
		n, _ := f.Read(buf)
		return buf[:n], nil
	}
	return os.ReadFile(path)
}

func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func min3(a, b, c int) int {
	m := a
	if b < m {
		m = b
	}
	if c < m {
		m = c
	}
	return m
}

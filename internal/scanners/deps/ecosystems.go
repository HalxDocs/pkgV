package deps

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func analyzeGoMod(path string, data []byte) []model.Finding {
	var findings []model.Finding
	base := strings.ToLower(path)
	if strings.HasSuffix(base, "go.sum") {
		return nil
	}
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "replace ") || strings.HasPrefix(trimmed, "replace(") {
			switch {
			case strings.Contains(trimmed, "../") || strings.Contains(trimmed, "=> ./") || strings.Contains(trimmed, "=> ../"):
				findings = append(findings, newFinding("deps/go-replace-local", model.SeverityMedium, path, i+1,
					"go.mod replace redirects a module to a local path: "+truncate(trimmed, 140)))
			case strings.Contains(trimmed, "http://") || strings.Contains(trimmed, ".git "):
				findings = append(findings, newFinding("deps/go-replace-remote", model.SeverityHigh, path, i+1,
					"go.mod replace redirects a module to a remote location: "+truncate(trimmed, 140)))
			case trimmed != "replace (" && strings.Contains(trimmed, "=>"):
				findings = append(findings, newFinding("deps/go-replace", model.SeverityLow, path, i+1,
					"go.mod replace directive changes module resolution: "+truncate(trimmed, 140)))
			}
		}
	}
	return findings
}

func analyzeCargo(path string, data []byte) []model.Finding {
	var findings []model.Finding
	isBuildScript := strings.EqualFold(filepathBase(path), "build.rs")
	if isBuildScript {
		findings = append(findings, newFinding("deps/cargo-build-script", model.SeverityMedium, path, 0,
			"Cargo build.rs executes arbitrary Rust code at build time. Review it like a postinstall script."))
		return findings
	}
	for i, line := range strings.Split(string(data), "\n") {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "path ="):
			findings = append(findings, newFinding("deps/local-path-dependency", model.SeverityLow, path, i+1,
				"Cargo dependency uses a local path: "+truncate(line, 140)))
		case strings.Contains(lower, "git =") && strings.Contains(lower, "http://"):
			findings = append(findings, newFinding("deps/insecure-git-url", model.SeverityHigh, path, i+1,
				"Cargo git dependency uses plaintext HTTP: "+truncate(line, 140)))
		case strings.Contains(lower, "git ="):
			findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, i+1,
				"Cargo dependency is fetched from git, bypassing the registry: "+truncate(line, 140)))
		case strings.Contains(lower, "source = \"git+http"):
			findings = append(findings, newFinding("deps/insecure-git-url", model.SeverityHigh, path, i+1,
				"Cargo.lock source uses an insecure git transport."))
		}
	}
	return findings
}

func filepathBase(p string) string {
	if idx := strings.LastIndex(p, "/"); idx >= 0 {
		return p[idx+1:]
	}
	return p
}

type composerFile struct {
	Require      map[string]string            `json:"require"`
	RequireDev   map[string]string            `json:"require-dev"`
	Scripts      map[string]json.RawMessage   `json:"scripts"`
	Repositories []map[string]json.RawMessage `json:"repositories"`
}

func analyzeComposer(path string, data []byte) []model.Finding {
	var findings []model.Finding
	var cf composerFile
	if err := json.Unmarshal(data, &cf); err != nil {
		return findings
	}
	lineOf := func(key string) int {
		idx := strings.Index(string(data), `"`+key+`"`)
		if idx < 0 {
			return 0
		}
		return 1 + strings.Count(string(data[:idx]), "\n")
	}
	for name, version := range cf.Require {
		v := strings.TrimSpace(version)
		if v == "*" || v == "dev-master" || v == "dev-main" || strings.HasPrefix(v, "dev-") {
			findings = append(findings, newFinding("deps/unpinned-dependency", model.SeverityLow, path, lineOf(name),
				"Composer dependency "+name+" is not pinned ("+truncate(v, 60)+")."))
		}
	}
	for name, raw := range cf.Scripts {
		script := strings.ToLower(string(raw))
		if strings.Contains(script, "curl") || strings.Contains(script, "wget") || strings.Contains(script, "http://") || strings.Contains(script, "passthru") || strings.Contains(script, "shell_exec") {
			findings = append(findings, newFinding("deps/composer-script-exec", model.SeverityHigh, path, lineOf(name),
				"Composer script "+name+" runs a network/shell command at install time."))
		}
	}
	for _, repo := range cf.Repositories {
		typ := repoString(repo, "type")
		url := repoString(repo, "url")
		if url == "" {
			url = repoString(repo, "name")
		}
		if strings.HasPrefix(strings.ToLower(url), "http://") {
			findings = append(findings, newFinding("deps/insecure-registry-url", model.SeverityHigh, path, lineOf("repositories"),
				"Composer repository uses plaintext HTTP: "+truncate(url, 140)))
		}
		if typ == "vcs" || typ == "git" {
			findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, lineOf("repositories"),
				"Composer repository is a direct VCS checkout: "+truncate(url, 140)))
		}
	}
	return findings
}

func repoString(m map[string]json.RawMessage, key string) string {
	if raw, ok := m[key]; ok {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
	}
	return ""
}

func analyzeNugetConfig(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		if strings.Contains(strings.ToLower(line), "http://") && (strings.Contains(line, "packageSources") || strings.Contains(strings.ToLower(line), "value=") || strings.Contains(strings.ToLower(line), "source")) {
			findings = append(findings, newFinding("deps/insecure-registry-url", model.SeverityHigh, path, i+1,
				"NuGet source uses plaintext HTTP: "+truncate(line, 140)))
		}
	}
	return findings
}

var rePackageRef = regexp.MustCompile(`<PackageReference[^>]*Include="([^"]+)"([^>]*?)/?>`)

func analyzeCsproj(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		for _, m := range rePackageRef.FindAllStringSubmatch(line, -1) {
			name, rest := m[1], m[2]
			if !strings.Contains(rest, "Version") {
				// Version may be a child element on the next line; only flag
				// self-closing tags without Version.
				if strings.HasSuffix(strings.TrimSpace(m[0]), "/>") {
					findings = append(findings, newFinding("deps/unpinned-dependency", model.SeverityLow, path, i+1,
						"NuGet PackageReference "+name+" has no pinned Version."))
				}
			}
		}
	}
	return findings
}

func analyzeCabal(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "build-type:") && strings.Contains(lower, "custom") {
			findings = append(findings, newFinding("deps/custom-build-script", model.SeverityMedium, path, i+1,
				"Cabal package uses a custom build type (Setup.hs runs arbitrary Haskell at build time)."))
		}
		if strings.HasPrefix(lower, "source-repository") || strings.Contains(lower, "location:") && strings.Contains(lower, "http") {
			findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, i+1,
				"Cabal file references a remote source repository: "+truncate(line, 140)))
		}
	}
	return findings
}

func analyzeSwiftEtc(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, ".package(url:") && strings.Contains(lower, "http://"):
			findings = append(findings, newFinding("deps/insecure-git-url", model.SeverityHigh, path, i+1,
				"Swift package dependency uses plaintext HTTP: "+truncate(line, 140)))
		case strings.Contains(lower, ".package(url:"):
			findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, i+1,
				"Swift package dependency is fetched from git: "+truncate(line, 140)))
		case strings.Contains(lower, ".package(path:"):
			findings = append(findings, newFinding("deps/local-path-dependency", model.SeverityLow, path, i+1,
				"Swift dependency uses a local path: "+truncate(line, 140)))
		case strings.Contains(lower, "pod ") && !strings.Contains(line, "'") && !strings.Contains(line, "\""):
			// handled below by quote counting
		case strings.TrimSpace(lower) != "" && strings.HasPrefix(strings.TrimSpace(lower), "pod "):
			// pod 'Name' with a version has 2 quoted strings; without version, 1.
			if strings.Count(line, "'")+strings.Count(line, "\"") < 4 && !strings.Contains(line, ":git =>") {
				if strings.Contains(line, "pod '") || strings.Contains(line, "pod \"") {
					findings = append(findings, newFinding("deps/unpinned-dependency", model.SeverityLow, path, i+1,
						"CocoaPods pod has no version constraint: "+truncate(line, 140)))
				}
			}
		}
	}
	return findings
}

func analyzePubspec(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "path:"):
			findings = append(findings, newFinding("deps/local-path-dependency", model.SeverityLow, path, i+1,
				"pubspec dependency uses a local path: "+truncate(line, 140)))
		case strings.HasPrefix(lower, "git:"):
			findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, i+1,
				"pubspec dependency is fetched from git: "+truncate(line, 140)))
		case strings.HasPrefix(lower, "ref:") || strings.HasPrefix(lower, "url:") && strings.Contains(lower, "http"):
			if strings.Contains(lower, "http") {
				findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, i+1,
					"pubspec git dependency reference: "+truncate(line, 140)))
			}
		}
	}
	return findings
}

func analyzeMix(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "git:") && strings.Contains(lower, "http://"):
			findings = append(findings, newFinding("deps/insecure-git-url", model.SeverityHigh, path, i+1,
				"Mix dependency uses an insecure git URL: "+truncate(line, 140)))
		case strings.Contains(lower, "git:"):
			findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, i+1,
				"Mix dependency is fetched from git: "+truncate(line, 140)))
		case strings.Contains(lower, "path:"):
			findings = append(findings, newFinding("deps/local-path-dependency", model.SeverityLow, path, i+1,
				"Mix dependency uses a local path: "+truncate(line, 140)))
		}
	}
	return findings
}

func analyzeRuby(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "gem ") || strings.HasPrefix(lower, "gem \"") || strings.HasPrefix(lower, "gem '"):
			if strings.Contains(lower, "git:") && strings.Contains(lower, "http://") {
				findings = append(findings, newFinding("deps/insecure-git-url", model.SeverityHigh, path, i+1,
					"Gemfile git source uses plaintext HTTP: "+truncate(trimmed, 140)))
			} else if strings.Contains(lower, "git:") {
				findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, i+1,
					"Gem is fetched directly from git: "+truncate(trimmed, 140)))
			} else if strings.Contains(lower, "path:") {
				findings = append(findings, newFinding("deps/local-path-dependency", model.SeverityLow, path, i+1,
					"Gem uses a local path: "+truncate(trimmed, 140)))
			} else {
				quoted := strings.Count(trimmed, "'")/2 + strings.Count(trimmed, "\"")/2
				hasVersion := strings.Contains(trimmed, "~>") || strings.Contains(trimmed, ">=") || strings.Contains(trimmed, "==")
				if quoted < 2 && !hasVersion {
					findings = append(findings, newFinding("deps/unpinned-dependency", model.SeverityLow, path, i+1,
						"Gem has no version constraint: "+truncate(trimmed, 140)))
				}
			}
		case strings.Contains(lower, "spec.extensions"):
			findings = append(findings, newFinding("deps/native-extension", model.SeverityMedium, path, i+1,
				"Gemspec builds a native extension at install time."))
		case strings.HasPrefix(lower, "git"):
			// Gemfile.lock GIT section header lines handled by generic checks.
		}
	}
	return findings
}

func analyzeJVM(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "maven {") && strings.Contains(lower, "http://"):
			findings = append(findings, newFinding("deps/insecure-registry-url", model.SeverityHigh, path, i+1,
				"Gradle repository uses plaintext HTTP: "+truncate(line, 140)))
		case strings.Contains(lower, "url 'http://") || strings.Contains(lower, "url \"http://"):
			findings = append(findings, newFinding("deps/insecure-registry-url", model.SeverityHigh, path, i+1,
				"Build file repository uses plaintext HTTP: "+truncate(line, 140)))
		case strings.Contains(lower, "resolvers +=") && strings.Contains(lower, "http://"):
			findings = append(findings, newFinding("deps/insecure-registry-url", model.SeverityHigh, path, i+1,
				"sbt resolver uses plaintext HTTP: "+truncate(line, 140)))
		case strings.Contains(lower, "exec-maven-plugin") || strings.Contains(lower, "maven-antrun-plugin"):
			findings = append(findings, newFinding("deps/build-exec-plugin", model.SeverityLow, path, i+1,
				"Build plugin executes commands during the build: "+truncate(line, 140)))
		case strings.Contains(lower, "implementation files(") || strings.Contains(lower, "compile files("):
			findings = append(findings, newFinding("deps/local-path-dependency", model.SeverityLow, path, i+1,
				"Local jar files() dependency bypasses the repository: "+truncate(line, 140)))
		}
	}
	return findings
}

func analyzeRDescription(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "remotes:") || strings.Contains(lower, "github::") || strings.Contains(lower, "git::") {
			if strings.Contains(lower, "http://") {
				findings = append(findings, newFinding("deps/insecure-git-url", model.SeverityHigh, path, i+1,
					"R remote dependency uses plaintext HTTP: "+truncate(line, 140)))
			} else {
				findings = append(findings, newFinding("deps/git-dependency", model.SeverityMedium, path, i+1,
					"R dependency is fetched from git (Remotes field): "+truncate(line, 140)))
			}
		}
	}
	return findings
}

func analyzePerl(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "requires") {
			hasVersionQuote := strings.Count(trimmed, "'") >= 4 || strings.Count(trimmed, "\"") >= 4
			if !hasVersionQuote {
				findings = append(findings, newFinding("deps/unpinned-dependency", model.SeverityLow, path, i+1,
					"CPAN dependency has no version constraint: "+truncate(trimmed, 140)))
			}
		}
	}
	return findings
}

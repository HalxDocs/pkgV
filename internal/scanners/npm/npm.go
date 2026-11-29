package npm

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
	"github.com/HalxDocs/pkgV/internal/walker"
)

// Scanner audits npm manifests, lockfiles, configuration, and global packages.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "npm" }

// Description implements scanner.Scanner.
func (Scanner) Description() string {
	return "npm manifests, lifecycle scripts, lockfiles, config, and global packages"
}

type projectFiles struct {
	manifests  []string
	lockfiles  []string
	npmrcs     []string
	yarnrcs    []string
	pnpmfiles  []string
	walkErrors []error
}

// Scan implements scanner.Scanner.
func (s Scanner) Scan(ctx context.Context, opts scanner.Options) (scanner.Result, error) {
	result := scanner.Result{}
	files, err := discover(ctx, opts)
	if err != nil {
		result.AddError(s.Name(), "", err)
	}
	for _, path := range files.manifests {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if err := analyzeManifest(path, opts, &result); err != nil {
			result.AddError(s.Name(), path, err)
		}
		result.Stats.FilesScanned++
	}
	for _, path := range files.lockfiles {
		if err := analyzeLockfile(path, opts, &result); err != nil {
			result.AddError(s.Name(), path, err)
		}
		result.Stats.FilesScanned++
	}
	for _, path := range files.npmrcs {
		if err := analyzeNpmrc(path, &result); err != nil {
			result.AddError(s.Name(), path, err)
		}
		result.Stats.FilesScanned++
	}
	for _, path := range files.yarnrcs {
		if err := analyzeYarnrc(path, &result); err != nil {
			result.AddError(s.Name(), path, err)
		}
		result.Stats.FilesScanned++
	}
	for _, path := range files.pnpmfiles {
		result.Findings = append(result.Findings, model.Finding{
			RuleID:      "npm/pnpmfile-exec",
			Title:       "pnpm hook file executes code during install",
			Severity:    model.SeverityMedium,
			Category:    "npm",
			Confidence:  "high",
			Scanner:     s.Name(),
			File:        filepath.ToSlash(path),
			Message:     "A .pnpmfile.cjs hook runs arbitrary JavaScript during dependency resolution. Review every hook before installing.",
			Remediation: "Remove the hook, pin the pnpm version, and review the file in version control.",
			Tags:        []string{"npm", "install-hook"},
		})
		result.Stats.FilesScanned++
	}
	if opts.NpmGlobal {
		if _, err := scanGlobal(ctx, opts, &result); err != nil {
			result.AddError(s.Name(), "global", err)
		}
	}
	return result, nil
}

func discover(ctx context.Context, opts scanner.Options) (projectFiles, error) {
	var out projectFiles
	seen := make(map[string]struct{})
	add := func(path string) {
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			return
		}
		seen[path] = struct{}{}
		switch filepath.Base(path) {
		case "package.json":
			out.manifests = append(out.manifests, path)
		case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml":
			out.lockfiles = append(out.lockfiles, path)
		case ".npmrc":
			out.npmrcs = append(out.npmrcs, path)
		case ".yarnrc", ".yarnrc.yml":
			out.yarnrcs = append(out.yarnrcs, path)
		case ".pnpmfile.cjs":
			out.pnpmfiles = append(out.pnpmfiles, path)
		}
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
		_, err = walker.Walk(ctx, walker.Options{
			Root:             root,
			IncludeHidden:    opts.IncludeHidden,
			RespectGitignore: opts.RespectGitignore,
			MaxFileSize:      opts.MaxFileSize,
			Exclude:          opts.Exclude,
			IgnorePaths:      opts.IgnorePaths,
		}, func(file walker.File) error {
			add(file.Path)
			return nil
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			out.walkErrors = append(out.walkErrors, err)
		}
	}
	return out, errors.Join(out.walkErrors...)
}

func analyzeManifest(path string, opts scanner.Options, result *scanner.Result) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	parsed, err := readManifest(path)
	if err != nil {
		return err
	}
	_ = data
	for name, spec := range parsed.allDependencies() {
		clean := model.CleanVersionOf(spec)
		purl := "pkg:npm/" + name
		if clean != "" {
			purl += "@" + clean
		}
		result.Components = append(result.Components, model.Component{
			Name: name, Version: spec, CleanVersion: clean,
			Ecosystem: "npm", PURL: purl, SourceFile: filepath.ToSlash(path),
		})
	}
	analyzeScripts(parsed, data, result)
	analyzeDependencySpecs(parsed, data, result)
	analyzeTyposquatting(parsed, data, result)
	analyzePublishConfig(parsed, data, result)
	analyzeBin(parsed, data, result)
	return nil
}

func analyzeScripts(pkg *manifest, data []byte, result *scanner.Result) {
	for _, name := range []string{"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"} {
		command, ok := pkg.Scripts[name]
		if !ok || strings.TrimSpace(command) == "" {
			continue
		}
		line := lineOfKey(data, name)
		severity := model.SeverityLow
		message := "Package defines a " + name + " lifecycle script: " + truncate(command, 160)
		ruleID := "npm/lifecycle-script"
		if reason := suspiciousCommand(command); reason != "" {
			severity = model.SeverityHigh
			ruleID = "npm/suspicious-lifecycle-script"
			message = "Lifecycle script " + name + " " + reason + ": " + truncate(command, 160)
		}
		result.Findings = append(result.Findings, newFinding(ruleID, "npm lifecycle script", severity, pkg.Path, line, message))
	}
}

func suspiciousCommand(command string) string {
	lower := strings.ToLower(command)
	checks := []struct {
		needle string
		reason string
	}{
		{"curl", "downloads remote content"},
		{"wget", "downloads remote content"},
		{"http://", "uses plaintext HTTP"},
		{"https://", "fetches remote content"},
		{"node -e", "executes inline JavaScript"},
		{"node --eval", "executes inline JavaScript"},
		{"python -c", "executes inline Python"},
		{"python3 -c", "executes inline Python"},
		{"bash -c", "executes a shell command"},
		{"sh -c", "executes a shell command"},
		{"powershell", "executes PowerShell"},
		{"base64", "decodes an embedded payload"},
		{"child_process", "spawns a child process"},
		{"eval(", "evaluates dynamic code"},
		{"/dev/tcp", "opens a raw network connection"},
		{"nc ", "invokes netcat"},
		{"chmod +x", "makes a downloaded file executable"},
		{"rm -rf", "deletes files recursively"},
		{"process.env", "reads process environment variables"},
	}
	for _, check := range checks {
		if strings.Contains(lower, check.needle) {
			return check.reason
		}
	}
	return ""
}

func analyzeDependencySpecs(pkg *manifest, data []byte, result *scanner.Result) {
	for name, spec := range pkg.allDependencies() {
		line := lineOfKey(data, name)
		ruleID := ""
		severity := model.SeverityLow
		message := ""
		switch {
		case strings.HasPrefix(spec, "git+http://"), strings.HasPrefix(spec, "git://"):
			ruleID, severity, message = "npm/insecure-git-dependency", model.SeverityHigh, "Dependency "+name+" is fetched over an unauthenticated git transport."
		case strings.HasPrefix(spec, "git+"):
			ruleID, severity, message = "npm/git-dependency", model.SeverityMedium, "Dependency "+name+" is fetched directly from git rather than the npm registry."
		case strings.HasPrefix(spec, "github:"):
			ruleID, severity, message = "npm/github-dependency", model.SeverityMedium, "Dependency "+name+" is fetched directly from GitHub."
		case strings.HasPrefix(spec, "http://"):
			ruleID, severity, message = "npm/insecure-tarball", model.SeverityHigh, "Dependency "+name+" uses a plaintext HTTP tarball."
		case strings.HasPrefix(spec, "https://"):
			ruleID, severity, message = "npm/remote-tarball", model.SeverityMedium, "Dependency "+name+" uses a remote tarball URL instead of a registry version."
		case strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, "link:"):
			ruleID, severity, message = "npm/local-dependency", model.SeverityLow, "Dependency "+name+" points at a local path, which may not exist on another machine."
		case spec == "*" || spec == "latest" || spec == "":
			ruleID, severity, message = "npm/unpinned-dependency", model.SeverityLow, "Dependency "+name+" is not pinned to a reviewable version."
		}
		if ruleID != "" {
			result.Findings = append(result.Findings, newFinding(ruleID, "risky npm dependency source", severity, pkg.Path, line, message))
		}
	}
}

func analyzePublishConfig(pkg *manifest, data []byte, result *scanner.Result) {
	registry := strings.TrimSpace(pkg.PublishConfig.Registry)
	if registry == "" {
		return
	}
	line := lineOfKey(data, "registry")
	if strings.HasPrefix(strings.ToLower(registry), "http://") {
		result.Findings = append(result.Findings, newFinding(
			"npm/insecure-publish-registry", "package publishes over HTTP", model.SeverityHigh,
			pkg.Path, line, "publishConfig.registry uses plaintext HTTP: "+truncate(registry, 120)))
	}
}

func analyzeBin(pkg *manifest, data []byte, result *scanner.Result) {
	if len(pkg.Bin) == 0 {
		return
	}
	var entries map[string]string
	if err := jsonUnmarshal(pkg.Bin, &entries); err != nil {
		var single string
		if jsonUnmarshal(pkg.Bin, &single) != nil {
			return
		}
		entries = map[string]string{pkg.Name: single}
	}
	for name, target := range entries {
		if target == "" {
			continue
		}
		clean := filepath.Clean(target)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			result.Findings = append(result.Findings, newFinding(
				"npm/bin-outside-package", "package bin points outside package", model.SeverityHigh,
				pkg.Path, lineOfKey(data, "bin"), "Bin entry "+name+" resolves outside the package: "+target))
		}
	}
}

func scanGlobal(ctx context.Context, opts scanner.Options, result *scanner.Result) (int, error) {
	roots := globalRoots(ctx, opts.Home)
	count := 0
	for _, root := range roots {
		if ctx.Err() != nil {
			return count, ctx.Err()
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			paths := []string{filepath.Join(root, entry.Name())}
			if strings.HasPrefix(entry.Name(), "@") {
				scoped, err := os.ReadDir(filepath.Join(root, entry.Name()))
				if err != nil {
					continue
				}
				paths = paths[:0]
				for _, child := range scoped {
					if child.IsDir() {
						paths = append(paths, filepath.Join(root, entry.Name(), child.Name()))
					}
				}
			}
			for _, dir := range paths {
				manifestPath := filepath.Join(dir, "package.json")
				if _, err := os.Stat(manifestPath); err != nil {
					continue
				}
				if err := analyzeManifest(manifestPath, opts, result); err != nil {
					result.AddError("npm", manifestPath, err)
					continue
				}
				count++
				result.Stats.FilesScanned++
			}
		}
	}
	return count, nil
}

func jsonUnmarshal(data []byte, target any) error {
	return json.Unmarshal(data, target)
}

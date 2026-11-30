package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

type npmLockfile struct {
	Name            string `json:"name"`
	LockfileVersion int    `json:"lockfileVersion"`
	Packages        map[string]struct {
		Name             string            `json:"name"`
		Version          string            `json:"version"`
		Resolved         string            `json:"resolved"`
		Integrity        string            `json:"integrity"`
		Link             bool              `json:"link"`
		HasInstallScript bool              `json:"hasInstallScript"`
		Dev              bool              `json:"dev"`
		Dependencies     map[string]string `json:"dependencies"`
	} `json:"packages"`
}

func analyzeLockfile(path string, opts scanner.Options, result *scanner.Result) error {
	switch filepath.Base(path) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return analyzeNpmLock(path, result)
	case "yarn.lock":
		return analyzeYarnLock(path, result)
	case "pnpm-lock.yaml":
		return analyzePnpmLock(path, result)
	}
	return nil
}

func analyzeNpmLock(path string, result *scanner.Result) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) > 32<<20 {
		return fmt.Errorf("lockfile exceeds 32 MiB")
	}
	var lock npmLockfile
	if err := json.Unmarshal(data, &lock); err != nil {
		return fmt.Errorf("parse lockfile: %w", err)
	}
	if lock.LockfileVersion < 2 || len(lock.Packages) == 0 {
		return nil
	}
	reconcileNpmLock(path, data, &lock, result)
	count := 0
	for key, pkg := range lock.Packages {
		if key == "" || pkg.Link {
			continue
		}
		if count >= 100 {
			break
		}
		name := strings.TrimPrefix(key, "node_modules/")
		line := lineOfKey(data, key)
		if pkg.Resolved != "" && strings.HasPrefix(strings.ToLower(pkg.Resolved), "http://") {
			result.Findings = append(result.Findings, newFinding(
				"npm/lockfile-insecure-resolved", "lockfile resolves package over HTTP", model.SeverityHigh,
				path, line, "Package "+name+" is pinned to a plaintext HTTP URL: "+truncate(pkg.Resolved, 140)))
			count++
		}
		if pkg.HasInstallScript {
			result.Findings = append(result.Findings, newFinding(
				"npm/transitive-install-script", "transitive dependency has an install script", model.SeverityMedium,
				path, line, "Package "+name+" runs an install script during npm install. Review its lifecycle scripts."))
			count++
		}
		if pkg.Resolved == "" {
			continue
		}
		if pkg.Integrity == "" && !strings.HasPrefix(pkg.Resolved, "file:") && !strings.HasPrefix(pkg.Resolved, "link:") {
			result.Findings = append(result.Findings, newFinding(
				"npm/lockfile-missing-integrity", "lockfile entry has no integrity hash", model.SeverityMedium,
				path, line, "Package "+name+" has a resolved URL but no integrity hash, so the tarball cannot be verified."))
			count++
		}
	}
	return nil
}

func analyzeYarnLock(path string, result *scanner.Result) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	count := 0
	for i, line := range lines {
		if count >= 100 {
			break
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "resolved ") && strings.Contains(trimmed, "http://") {
			result.Findings = append(result.Findings, newFinding(
				"npm/yarn-insecure-resolved", "yarn lockfile resolves package over HTTP", model.SeverityHigh,
				path, i+1, "Yarn lockfile contains a plaintext HTTP tarball."))
			count++
		}
	}
	return nil
}

func analyzePnpmLock(path string, result *scanner.Result) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	count := 0
	for i, line := range lines {
		if count >= 100 {
			break
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "tarball:") && strings.Contains(trimmed, "http://") {
			result.Findings = append(result.Findings, newFinding(
				"npm/pnpm-insecure-tarball", "pnpm lockfile uses HTTP tarball", model.SeverityHigh,
				path, i+1, "pnpm lockfile contains a plaintext HTTP tarball."))
			count++
		}
		if trimmed == "requiresBuild: true" {
			result.Findings = append(result.Findings, newFinding(
				"npm/pnpm-requires-build", "pnpm dependency builds native code", model.SeverityLow,
				path, i+1, "A dependency requires a build step. Verify the package before installing."))
			count++
		}
	}
	return nil
}

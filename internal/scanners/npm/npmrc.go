package npm

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

func analyzeNpmrc(path string, result *scanner.Result) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return fmt.Errorf(".npmrc exceeds 1 MiB")
	}
	info, _ := os.Stat(path)
	worldReadable := info != nil && info.Mode().Perm()&0o044 != 0

	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		lowerKey := strings.ToLower(key)
		lowerValue := strings.ToLower(value)
		switch {
		case lowerKey == "strict-ssl" && lowerValue == "false":
			result.Findings = append(result.Findings, newFinding(
				"npm/strict-ssl-disabled", "npm TLS verification disabled", model.SeverityCritical,
				path, i+1, "strict-ssl=false disables TLS certificate verification for package downloads."))
		case lowerKey == "registry" && strings.HasPrefix(lowerValue, "http://"):
			result.Findings = append(result.Findings, newFinding(
				"npm/insecure-registry", "npm registry uses plaintext HTTP", model.SeverityHigh,
				path, i+1, "Registry "+truncate(value, 120)+" is configured over plaintext HTTP."))
		case strings.Contains(lowerKey, "_authtoken") || strings.Contains(lowerKey, "_auth"):
			severity := model.SeverityMedium
			message := "npm auth token is stored in this file. Prefer an environment variable or credential helper."
			if worldReadable {
				severity = model.SeverityHigh
				message = "npm auth token is stored in a world-readable file."
			}
			result.Findings = append(result.Findings, newFinding(
				"npm/auth-token-file", "npm auth token on disk", severity, path, i+1, message))
		case lowerKey == "always-auth" && lowerValue == "true":
			result.Findings = append(result.Findings, newFinding(
				"npm/always-auth", "npm always sends authentication", model.SeverityLow,
				path, i+1, "always-auth=true sends credentials to every registry request."))
		case lowerKey == "ignore-scripts" && lowerValue == "false":
			result.Findings = append(result.Findings, newFinding(
				"npm/scripts-enabled", "npm install scripts explicitly enabled", model.SeverityLow,
				path, i+1, "ignore-scripts=false allows dependency lifecycle scripts to run during install."))
		case (lowerKey == "prefix" || lowerKey == "cache") && isTemporaryPath(lowerValue):
			result.Findings = append(result.Findings, newFinding(
				"npm/temp-install-path", "npm writes to a temporary directory", model.SeverityMedium,
				path, i+1, key+" points into a temporary or shared directory: "+truncate(value, 120)))
		}
	}
	return nil
}

func analyzeYarnrc(path string, result *scanner.Result) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "registry") && strings.Contains(lower, "http://") {
			result.Findings = append(result.Findings, newFinding(
				"npm/yarn-insecure-registry", "yarn registry uses plaintext HTTP", model.SeverityHigh,
				path, i+1, "Yarn is configured with a plaintext HTTP registry."))
		}
		if strings.Contains(lower, "unsafehttpwhitelist") {
			result.Findings = append(result.Findings, newFinding(
				"npm/yarn-unsafe-http-whitelist", "yarn allows unsafe HTTP hosts", model.SeverityHigh,
				path, i+1, "unsafeHttpWhitelist permits plaintext package downloads."))
		}
		if strings.Contains(lower, "enablescripts: false") {
			continue
		}
		if strings.Contains(lower, "enablescripts: true") {
			result.Findings = append(result.Findings, newFinding(
				"npm/yarn-scripts-enabled", "yarn install scripts enabled", model.SeverityLow,
				path, i+1, "enableScripts: true allows dependency lifecycle scripts to run."))
		}
	}
	return nil
}

func isTemporaryPath(value string) bool {
	value = filepath.ToSlash(strings.ToLower(value))
	return strings.HasPrefix(value, "/tmp/") || strings.HasPrefix(value, "/var/tmp/") ||
		strings.HasPrefix(value, "/dev/shm/") || strings.HasPrefix(value, "c:/windows/temp")
}

package deps

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

// analyzeReconcile cross-checks a manifest against its lockfile in the same
// directory and reports direct dependencies that fail to resolve. Drift
// between manifest and lock is a supply-chain tamper/staleness signal.
func analyzeReconcile(path string, data []byte) []model.Finding {
	switch kindOf(path) {
	case "go":
		return reconcileGo(path, data)
	case "cargo":
		return reconcileCargo(path, data)
	case "composer":
		return reconcileComposer(path, data)
	}
	return nil
}

func readSibling(path, name string) ([]byte, bool) {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(path), name))
	if err != nil {
		return nil, false
	}
	if len(data) > maxManifestBytes {
		data = data[:maxManifestBytes]
	}
	return data, true
}

func reconcileGo(path string, data []byte) []model.Finding {
	sumData, ok := readSibling(path, "go.sum")
	if !ok {
		return []model.Finding{newFinding("deps/lock-drift-missing-lockfile", model.SeverityLow, path, 0,
			"go.mod has no sibling go.sum; dependency hashes cannot be verified.")}
	}
	// module version -> present in go.sum
	have := map[string]struct{}{}
	for _, line := range strings.Split(string(sumData), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			have[f[0]+" "+strings.TrimSuffix(f[1], "/go.mod")] = struct{}{}
		}
	}
	var findings []model.Finding
	for i, raw := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		var mod, ver string
		if len(fields) == 3 && fields[0] == "require" {
			mod, ver = fields[1], fields[2]
		} else if len(fields) == 2 && strings.HasPrefix(fields[1], "v") && strings.Contains(fields[0], ".") && !strings.HasPrefix(strings.TrimSpace(raw), "//") {
			mod, ver = fields[0], fields[1]
		} else {
			continue
		}
		if _, ok := have[mod+" "+ver]; !ok && len(findings) < 25 {
			findings = append(findings, newFinding("deps/lock-drift-unresolved", model.SeverityHigh, path, i+1,
				"go.mod requires "+mod+" "+ver+" but go.sum has no hash for it — the lockfile is stale or was tampered with."))
		}
	}
	return findings
}

var reCargoDepHead = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=`)

func reconcileCargo(path string, data []byte) []model.Finding {
	lockData, ok := readSibling(path, "Cargo.lock")
	if !ok {
		return []model.Finding{newFinding("deps/lock-drift-missing-lockfile", model.SeverityLow, path, 0,
			"Cargo.toml has no sibling Cargo.lock in this directory.")}
	}
	locked := map[string]struct{}{}
	reLockName := regexp.MustCompile(`(?m)^name\s*=\s*"([^"]+)"`)
	for _, m := range reLockName.FindAllStringSubmatch(string(lockData), -1) {
		locked[m[1]] = struct{}{}
	}
	inDeps := false
	var findings []model.Finding
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			inDeps = line == "[dependencies]" || strings.HasPrefix(line, "[dependencies.") || line == "[dev-dependencies]" || line == "[build-dependencies]"
			continue
		}
		if !inDeps {
			continue
		}
		m := reCargoDepHead.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if _, ok := locked[m[1]]; !ok && len(findings) < 25 {
			// Path dependencies legitimately appear in Cargo.lock too;
			// path-only entries are exempt.
			if strings.Contains(line, "path =") {
				continue
			}
			findings = append(findings, newFinding("deps/lock-drift-unresolved", model.SeverityMedium, path, i+1,
				"Cargo dependency "+m[1]+" has no [[package]] entry in Cargo.lock."))
		}
	}
	return findings
}

type composerLock struct {
	Packages []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"packages"`
	PackagesDev []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"packages-dev"`
}

func reconcileComposer(path string, data []byte) []model.Finding {
	lockData, ok := readSibling(path, "composer.lock")
	if !ok {
		return []model.Finding{newFinding("deps/lock-drift-missing-lockfile", model.SeverityLow, path, 0,
			"composer.json has no sibling composer.lock.")}
	}
	var cf composerFile
	if json.Unmarshal(data, &cf) != nil {
		return nil
	}
	var lock composerLock
	if json.Unmarshal(lockData, &lock) != nil {
		return nil
	}
	locked := map[string]struct{}{}
	for _, p := range append(append([]struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}{}, lock.Packages...), lock.PackagesDev...) {
		locked[strings.ToLower(p.Name)] = struct{}{}
	}
	var findings []model.Finding
	check := func(deps map[string]string) {
		for name := range deps {
			lower := strings.ToLower(name)
			if lower == "php" || strings.HasPrefix(lower, "ext-") || strings.HasPrefix(lower, "lib-") {
				continue
			}
			if _, ok := locked[lower]; !ok && len(findings) < 25 {
				findings = append(findings, newFinding("deps/lock-drift-unresolved", model.SeverityMedium, path, 0,
					"Composer dependency "+name+" has no entry in composer.lock."))
			}
		}
	}
	check(cf.Require)
	check(cf.RequireDev)
	return findings
}

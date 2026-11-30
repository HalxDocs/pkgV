package npm

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

// reconcileNpmLock diffs package.json against package-lock.json. Drift
// between what you declared and what the lockfile resolved is a classic
// supply-chain tamper signal (added/removed/swapped dependencies).
func reconcileNpmLock(lockPath string, data []byte, lock *npmLockfile, result *scanner.Result) {
	manifestPath := filepath.Join(filepath.Dir(lockPath), "package.json")
	manifest, err := readManifest(manifestPath)
	if err != nil || manifest == nil {
		return
	}
	declared := manifest.allDependencies()
	root, hasRoot := lock.Packages[""]
	if !hasRoot {
		return
	}
	add := func(rule string, sev model.Severity, name, msg string) {
		result.Findings = append(result.Findings, newFinding(rule, "npm lockfile drift", sev, lockPath, lineOfKey(data, name), msg))
	}
	count := 0
	// Manifest -> lock root: declared but not recorded in the lock root.
	var names []string
	for name := range declared {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := root.Dependencies[name]; !ok && count < 25 {
			add("npm/lock-drift-missing", model.SeverityMedium, name,
				"Dependency "+name+" is declared in package.json but absent from the lockfile root — the lockfile may be stale or hand-edited.")
			count++
		}
	}
	// Lock root -> manifest: recorded but not declared (phantom dependency).
	names = names[:0]
	for name := range root.Dependencies {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := declared[name]; !ok && count < 50 {
			add("npm/lock-drift-phantom", model.SeverityHigh, name,
				"Lockfile root depends on "+name+" but package.json does not declare it — a phantom dependency may have been injected into the resolution.")
			count++
		}
	}
	// Declared dependencies must resolve somewhere in the lock tree.
	for name := range declared {
		if count >= 75 {
			break
		}
		found := false
		for key := range lock.Packages {
			if key == "node_modules/"+name || strings.HasSuffix(key, "/node_modules/"+name) {
				found = true
				break
			}
		}
		if !found {
			add("npm/lock-drift-unresolved", model.SeverityMedium, name,
				"Declared dependency "+name+" has no resolved entry anywhere in package-lock.json.")
			count++
		}
	}
}

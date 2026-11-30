package deps

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

// componentsFor extracts SBOM components from the ecosystems with simple,
// reliable version declarations. Other ecosystems contribute findings but
// no components (their version syntax is too loose to trust for SBOM/OSV).
func componentsFor(path string, data []byte) []model.Component {
	kind := kindOf(path)
	src := filepath.ToSlash(path)
	var out []model.Component
	add := func(name, spec, ecosystem, purlType string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		clean := model.CleanVersionOf(spec)
		purl := "pkg:" + purlType + "/" + name
		if clean != "" {
			purl += "@" + clean
		}
		out = append(out, model.Component{
			Name: name, Version: spec, CleanVersion: clean,
			Ecosystem: ecosystem, PURL: purl, SourceFile: src,
		})
	}
	switch kind {
	case "pip":
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
				continue
			}
			m := reReqName.FindString(line)
			if m == "" {
				continue
			}
			specRaw := strings.TrimSpace(line[len(m):])
			// strip extras for the version spec, keep ==x.y.z when present
			version := ""
			if idx := strings.Index(specRaw, "=="); idx >= 0 {
				version = strings.TrimSpace(specRaw[idx+2:])
				if cut := strings.IndexAny(version, " \t;,"); cut >= 0 {
					version = version[:cut]
				}
			} else {
				version = specRaw
			}
			add(m, version, "PyPI", "pypi")
		}
	case "go":
		for _, raw := range strings.Split(string(data), "\n") {
			fields := strings.Fields(strings.TrimSpace(raw))
			if len(fields) == 2 && strings.HasPrefix(fields[1], "v") && strings.Contains(fields[0], ".") {
				add(fields[0], fields[1], "Go", "golang")
			}
			if len(fields) == 3 && fields[0] == "require" {
				add(fields[1], fields[2], "Go", "golang")
			}
		}
	case "cargo", "cargo-build":
		inDeps := false
		reDep := regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"`)
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "[") {
				inDeps = line == "[dependencies]" || strings.HasPrefix(line, "[dependencies.") || line == "[dev-dependencies]" || line == "[build-dependencies]"
				continue
			}
			if !inDeps {
				continue
			}
			if m := reDep.FindStringSubmatch(line); m != nil {
				add(m[1], m[2], "crates.io", "cargo")
			}
		}
	case "composer":
		var cf composerFile
		if json.Unmarshal(data, &cf) == nil {
			for name, version := range cf.Require {
				add(name, version, "Packagist", "composer")
			}
		}
	}
	return out
}

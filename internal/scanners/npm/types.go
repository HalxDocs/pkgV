// Package npm audits JavaScript and TypeScript projects and installed npm
// packages without executing any project code.
package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HalxDocs/pkgV/internal/model"
)

const maxManifestSize = 4 << 20

type manifest struct {
	Path                 string
	Dir                  string
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Private              bool              `json:"private"`
	Scripts              map[string]string `json:"scripts"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	BundledDependencies  []string          `json:"bundledDependencies"`
	Bin                  json.RawMessage   `json:"bin"`
	PublishConfig        publishConfig     `json:"publishConfig"`
	Workspaces           json.RawMessage   `json:"workspaces"`
	PackageManager       string            `json:"packageManager"`
}

type publishConfig struct {
	Registry string `json:"registry"`
}

func readManifest(path string) (*manifest, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxManifestSize {
		return nil, fmt.Errorf("manifest exceeds %d bytes", maxManifestSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var parsed manifest
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}
	parsed.Path = path
	parsed.Dir = filepath.Dir(path)
	return &parsed, nil
}

func (m *manifest) allDependencies() map[string]string {
	out := make(map[string]string)
	for _, deps := range []map[string]string{m.Dependencies, m.DevDependencies, m.OptionalDependencies, m.PeerDependencies} {
		for name, version := range deps {
			out[name] = version
		}
	}
	return out
}

func (m *manifest) productionDependencies() map[string]string {
	out := make(map[string]string, len(m.Dependencies)+len(m.OptionalDependencies))
	for name, version := range m.Dependencies {
		out[name] = version
	}
	for name, version := range m.OptionalDependencies {
		out[name] = version
	}
	return out
}

func newFinding(ruleID, title string, severity model.Severity, file string, line int, message string) model.Finding {
	return model.Finding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   severity,
		Category:   "npm",
		Confidence: "high",
		Scanner:    "npm",
		File:       filepath.ToSlash(file),
		Line:       line,
		Message:    message,
	}
}

func lineOfKey(data []byte, key string) int {
	needle := []byte(`"` + key + `"`)
	offset := strings.Index(string(data), string(needle))
	if offset < 0 {
		return 0
	}
	line := 1
	for i := 0; i < offset; i++ {
		if data[i] == '\n' {
			line++
		}
	}
	return line
}

func truncate(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}

func modTime(path string) time.Time {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

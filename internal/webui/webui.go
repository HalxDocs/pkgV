// Package webui is the scanner core behind pkgV's browser build. It is
// platform-agnostic (no filesystem or process access): callers supply
// file contents (from a browser file picker, tests, or a future API)
// and get back plain findings. This is what makes pkgV usable on
// iPhone/HarmonyOS-class devices where native binaries cannot run.
package webui

import (
	"encoding/json"
	"path"
	"strings"
	"sync"

	"github.com/HalxDocs/pkgV/internal/anomaly"
	"github.com/HalxDocs/pkgV/internal/engine"
	"github.com/HalxDocs/pkgV/internal/rules"
)

// FileInput is one in-memory file to scan.
type FileInput struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Finding is the browser-friendly finding shape (JSON-stable).
type Finding struct {
	RuleID    string `json:"rule_id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	File      string `json:"file"`
	Line      int    `json:"line,omitempty"`
	Message   string `json:"message"`
	Snippet   string `json:"snippet,omitempty"`
	ScannedAs string `json:"scanned_as,omitempty"`
}

const maxFileBytes = 2 << 20
const maxFiles = 500

var (
	loadOnce sync.Once
	eng      *engine.Engine
	loadErr  error
)

func engineInstance() (*engine.Engine, error) {
	loadOnce.Do(func() {
		set, err := rules.LoadBuiltin()
		if err != nil {
			loadErr = err
			return
		}
		eng = engine.New(set, engine.Options{Scanner: "web", MaxFindingsPerFile: 100, RedactSecrets: true})
	})
	return eng, loadErr
}

// ScanFiles scans in-memory files with the full built-in rule corpus
// (including deep-decode rescan) plus lightweight npm manifest checks.
// When deep is true, statistical anomaly checks also run (hidden
// Unicode, homoglyphs, oversized lines, covert endpoints).
func ScanFiles(files []FileInput, deep bool) ([]Finding, error) {
	e, err := engineInstance()
	if err != nil {
		return nil, err
	}
	var out []Finding
	if len(files) > maxFiles {
		files = files[:maxFiles]
	}
	for _, f := range files {
		if len(f.Content) > maxFileBytes || f.Path == "" {
			continue
		}
		for _, found := range e.ScanFile(f.Path, []byte(f.Content)) {
			out = append(out, Finding{
				RuleID: found.RuleID, Title: found.Title, Severity: found.Severity.String(),
				File: found.File, Line: found.Line, Message: found.Message, Snippet: found.Snippet,
			})
		}
		for _, found := range anomaly.Analyze(f.Path, []byte(f.Content), 0o644, anomaly.Options{Deep: deep}) {
			out = append(out, Finding{
				RuleID: found.RuleID, Title: found.Title, Severity: found.Severity.String(),
				File: found.File, Line: found.Line, Message: found.Message, Snippet: found.Snippet,
			})
		}
		out = append(out, scanManifestBytes(f.Path, f.Content)...)
	}
	if out == nil {
		out = []Finding{}
	}
	return out, nil
}

type miniManifest struct {
	Scripts      map[string]string `json:"scripts"`
	Dependencies map[string]string `json:"dependencies"`
}

var suspiciousWords = []string{"curl", "wget", "http://", "https://", "node -e", "bash -c", "sh -c", "powershell", "base64", "eval(", "child_process"}

// scanManifestBytes mirrors the native npm scanner's headline checks for
// package.json content supplied in-memory (browser has no lockfiles).
func scanManifestBytes(p, content string) []Finding {
	if path.Base(strings.ToLower(p)) != "package.json" {
		return nil
	}
	var m miniManifest
	if json.Unmarshal([]byte(content), &m) != nil {
		return nil
	}
	var out []Finding
	add := func(rule, sev, msg string) {
		out = append(out, Finding{RuleID: rule, Title: rule, Severity: sev, File: p, Message: msg, ScannedAs: "npm"})
	}
	for _, name := range []string{"preinstall", "install", "postinstall", "prepare"} {
		cmd, ok := m.Scripts[name]
		if !ok || strings.TrimSpace(cmd) == "" {
			continue
		}
		lower := strings.ToLower(cmd)
		suspicious := ""
		for _, w := range suspiciousWords {
			if strings.Contains(lower, w) {
				suspicious = w
				break
			}
		}
		if suspicious != "" {
			add("npm/suspicious-lifecycle-script", "high", "Lifecycle script "+name+" contains "+suspicious+": "+truncate(cmd, 140))
		} else {
			add("npm/lifecycle-script", "low", "Package defines a "+name+" lifecycle script: "+truncate(cmd, 140))
		}
	}
	for name, spec := range m.Dependencies {
		s := strings.ToLower(strings.TrimSpace(spec))
		switch {
		case strings.HasPrefix(s, "git+http://"), strings.HasPrefix(s, "git://"), strings.HasPrefix(s, "http://"):
			add("npm/insecure-dependency", "high", "Dependency "+name+" uses an insecure transport: "+truncate(spec, 100))
		case strings.HasPrefix(s, "git+"), strings.HasPrefix(s, "github:"), strings.HasPrefix(s, "https://"):
			add("npm/git-dependency", "medium", "Dependency "+name+" bypasses the registry: "+truncate(spec, 100))
		case s == "*" || s == "latest" || s == "":
			add("npm/unpinned-dependency", "low", "Dependency "+name+" is not pinned to a reviewable version.")
		}
	}
	return out
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

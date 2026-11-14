// Package tools audits AI coding assistants, MCP servers, editor tasks, and
// instruction files for risky automation and prompt injection.
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/engine"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
	"github.com/HalxDocs/pkgV/internal/textutil"
)

// Scanner inspects AI tool configuration and instruction files.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "tools" }

// Description implements scanner.Scanner.
func (Scanner) Description() string {
	return "MCP servers, AI coding tool settings, editor tasks, and prompt injection"
}

// Scan implements scanner.Scanner.
func (s Scanner) Scan(ctx context.Context, opts scanner.Options) (scanner.Result, error) {
	result := scanner.Result{}
	eng := engine.New(opts.RuleSet, engine.Options{
		Scanner:            s.Name(),
		MaxFindingsPerFile: opts.MaxFindingsPerFile,
		RedactSecrets:      opts.RedactSecrets,
		IgnoredRules:       opts.IgnoreRules,
	})
	files := discover(opts)
	for _, path := range files {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		data, err := readLimited(path, opts.MaxFileSize)
		if err != nil {
			result.AddError(s.Name(), path, err)
			continue
		}
		result.Stats.FilesScanned++
		result.Stats.BytesScanned += int64(len(data))
		result.Findings = append(result.Findings, eng.ScanFile(displayPath(path), data)...)
		result.Findings = append(result.Findings, analyzeFile(path, data)...)
	}
	return result, nil
}

func discover(opts scanner.Options) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(path string) {
		if path == "" {
			return
		}
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			return
		}
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			return
		}
		seen[path] = struct{}{}
		out = append(out, path)
	}
	addHome := func(parts ...string) {
		home := opts.Home
		if home == "" {
			home, _ = os.UserHomeDir()
		}
		if home == "" {
			return
		}
		add(filepath.Join(append([]string{home}, parts...)...))
	}

	projectRel := []string{
		".mcp.json", ".claude/settings.json", ".claude/settings.local.json",
		".cursor/mcp.json", ".cursorrules", ".windsurfrules",
		".vscode/settings.json", ".vscode/tasks.json",
		".gemini/settings.json", ".codex/config.toml",
		".aider.conf.yml", ".continue/config.json",
		"opencode.json", "opencode.jsonc", ".opencode/opencode.json",
		"CLAUDE.md", "AGENTS.md", "GEMINI.md", ".github/copilot-instructions.md",
	}
	homeRel := []string{
		".claude.json", ".claude/settings.json", ".claude/CLAUDE.md",
		".cursor/mcp.json", ".cursorrules",
		".codeium/windsurf/mcp_config.json", ".windsurf/mcp.json",
		".config/Claude/claude_desktop_config.json",
		"Library/Application Support/Claude/claude_desktop_config.json",
		".config/Code/User/settings.json", ".config/Code/User/tasks.json",
		".config/Code - OSS/User/settings.json", ".config/Code - OSS/User/tasks.json",
		".config/opencode/opencode.json", ".config/opencode/config.json",
		".gemini/settings.json", ".codex/config.toml",
		".config/zed/settings.json", ".continue/config.json", ".aider.conf.yml",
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
		for _, rel := range projectRel {
			add(filepath.Join(root, filepath.FromSlash(rel)))
		}
	}
	for _, rel := range homeRel {
		addHome(filepath.FromSlash(rel))
	}
	// Cursor rules are stored as one file per rule.
	for _, root := range opts.Roots {
		dir := filepath.Join(root, ".cursor", "rules")
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".mdc") {
				add(filepath.Join(dir, entry.Name()))
			}
		}
	}
	home := opts.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home != "" {
		entries, err := os.ReadDir(filepath.Join(home, ".cursor", "rules"))
		if err == nil {
			for _, entry := range entries {
				if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".mdc") {
					add(filepath.Join(home, ".cursor", "rules", entry.Name()))
				}
			}
		}
	}
	return out
}

func analyzeFile(path string, data []byte) []model.Finding {
	base := strings.ToLower(filepath.Base(path))
	var findings []model.Finding
	if strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".jsonc") {
		if parsed, err := parseJSON(data); err == nil {
			findings = append(findings, analyzeMCP(path, data, parsed)...)
			findings = append(findings, analyzeJSONSettings(path, data, parsed, base)...)
			findings = append(findings, analyzeVSCodeTasks(path, data, parsed, base)...)
		}
	}
	if strings.HasSuffix(base, ".md") || strings.HasSuffix(base, ".mdc") ||
		base == ".cursorrules" || base == ".windsurfrules" || base == "copilot-instructions.md" {
		findings = append(findings, analyzePrompt(path, data)...)
	}
	if strings.HasSuffix(base, ".toml") {
		findings = append(findings, analyzeTOML(path, data)...)
	}
	return findings
}

func parseJSON(data []byte) (any, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("empty")
	}
	var parsed any
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

func finding(ruleID, title string, severity model.Severity, file string, line int, message string) model.Finding {
	return model.Finding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   severity,
		Category:   "tools",
		Confidence: "high",
		Scanner:    "tools",
		File:       filepath.ToSlash(file),
		Line:       line,
		Message:    message,
	}
}

func lineOfKey(data []byte, key string) int {
	offset := strings.Index(string(data), `"`+key+`"`)
	if offset < 0 {
		return 0
	}
	index := textutil.NewLineIndex(data)
	line, _ := index.Position(offset)
	return line
}

func lineOfSubstring(data []byte, needle string) int {
	offset := strings.Index(string(data), needle)
	if offset < 0 {
		return 0
	}
	index := textutil.NewLineIndex(data)
	line, _ := index.Position(offset)
	return line
}

func readLimited(path string, max int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if max > 0 && info.Size() > max {
		return nil, fmt.Errorf("file exceeds %d bytes", max)
	}
	return os.ReadFile(path)
}

func displayPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	cwd, err := os.Getwd()
	if err == nil {
		if rel, relErr := filepath.Rel(cwd, abs); relErr == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(abs)
}

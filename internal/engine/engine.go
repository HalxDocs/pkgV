// Package engine applies declarative rules to file content and paths.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/rule"
	"github.com/HalxDocs/pkgV/internal/rules"
	"github.com/HalxDocs/pkgV/internal/textutil"
)

// Options controls content scanning behavior.
type Options struct {
	Scanner            string
	MaxFindingsPerFile int
	RedactSecrets      bool
	MaxSnippet         int
	IgnoredRules       []string
}

// Engine is a compiled, concurrency-safe rule runner.
type Engine struct {
	rules []*compiledRule
	index *keywordIndex
	opts  Options
}

type compiledRule struct {
	Rule *rule.Compiled
}

// New compiles an engine from a rule set.
func New(set *rules.Set, opts Options) *Engine {
	if opts.Scanner == "" {
		opts.Scanner = "repo"
	}
	if opts.MaxFindingsPerFile <= 0 {
		opts.MaxFindingsPerFile = 500
	}
	if opts.MaxSnippet <= 0 {
		opts.MaxSnippet = 240
	}
	e := &Engine{opts: opts}
	if set == nil {
		e.index = buildKeywordIndex(nil)
		return e
	}
	ignored := make(map[string]struct{}, len(opts.IgnoredRules))
	for _, id := range opts.IgnoredRules {
		ignored[id] = struct{}{}
	}
	for _, compiled := range set.Rules {
		if !compiled.Rule.IsEnabled() {
			continue
		}
		if _, skip := ignored[compiled.Rule.ID]; skip {
			continue
		}
		e.rules = append(e.rules, &compiledRule{Rule: compiled})
	}
	e.index = buildKeywordIndex(e.rules)
	return e
}

// RuleCount returns the number of active rules.
func (e *Engine) RuleCount() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// ScanFile evaluates every applicable rule against one file, then
// deep-decoding: embedded base64/hex/XOR payloads are decoded (bounded)
// and re-scanned so second-stage code cannot hide behind encoding.
func (e *Engine) ScanFile(displayPath string, data []byte) []model.Finding {
	return e.scanFile(displayPath, data, 0)
}

func (e *Engine) scanFile(displayPath string, data []byte, depth int) []model.Finding {
	if e == nil || len(e.rules) == 0 {
		return nil
	}
	displayPath = filepath.ToSlash(displayPath)
	base := strings.ToLower(filepath.Base(displayPath))
	text := isText(data)
	matchedKeywords := map[int]struct{}{}
	if text {
		matchedKeywords = e.index.match(data)
	}

	var findings []model.Finding
	seen := make(map[string]struct{})
	lineIndex := textutil.NewLineIndex(data)

	for i, compiled := range e.rules {
		r := compiled.Rule.Rule
		if !r.MatchesPath(displayPath) || !r.MatchesFileType(base) {
			continue
		}
		if r.Type == rule.TypePath || r.Type == rule.TypeGlob {
			finding := e.makeFinding(r, displayPath, 0, 0, "")
			if addFinding(&findings, seen, finding, e.opts.MaxFindingsPerFile) {
				// Path rules do not consume the per-file content budget.
			}
			continue
		}
		if !text {
			continue
		}
		if !alwaysRule(e.index, i) {
			if _, ok := matchedKeywords[i]; !ok {
				continue
			}
		}
		if r.Type != rule.TypeRegex && r.Type != rule.TypeLiteral {
			continue
		}
		if len(compiled.Rule.Regexps) == 0 {
			continue
		}
		if r.Mode == rule.ModeAll {
			e.scanAll(compiled, displayPath, data, lineIndex, &findings, seen)
			continue
		}
		e.scanAny(compiled, displayPath, data, lineIndex, &findings, seen)
	}
	if depth < maxDecodeDepth && text {
		for _, cand := range decodeCandidates(data) {
			sub := e.scanFile(displayPath+"!"+cand.Kind, cand.Data, depth+1)
			for _, f := range sub {
				if depth > 0 {
					f.Snippet = truncateSnippet(f.Snippet)
				}
				findings = append(findings, f)
				if len(findings) >= e.opts.MaxFindingsPerFile {
					return findings
				}
			}
			// A decoded payload that itself matched serious rules is
			// evidence; plain decoded blobs with no matches stay silent.
		}
	}
	return findings
}

func truncateSnippet(s string) string {
	if len(s) > 240 {
		return s[:240] + "..."
	}
	return s
}

func alwaysRule(index *keywordIndex, ruleIndex int) bool {
	for _, candidate := range index.always {
		if candidate == ruleIndex {
			return true
		}
	}
	return false
}

func (e *Engine) scanAny(compiled *compiledRule, displayPath string, data []byte, lines *textutil.LineIndex, findings *[]model.Finding, seen map[string]struct{}) {
	r := compiled.Rule.Rule
	for _, re := range compiled.Rule.Regexps {
		for _, match := range re.FindAllIndex(data, -1) {
			start, end := match[0], match[1]
			if start == end || !e.qualifies(r, data[start:end]) {
				continue
			}
			line, column := lines.Position(start)
			snippet := e.snippet(data, lines, start, end, r, displayPath)
			finding := e.makeFinding(r, displayPath, line, column, snippet)
			finding.Fingerprint = fingerprint(r.ID, displayPath, string(data[start:end]))
			if !addFinding(findings, seen, finding, e.opts.MaxFindingsPerFile) {
				return
			}
		}
	}
}

func (e *Engine) scanAll(compiled *compiledRule, displayPath string, data []byte, lines *textutil.LineIndex, findings *[]model.Finding, seen map[string]struct{}) {
	r := compiled.Rule.Rule
	earliest := -1
	earliestEnd := -1
	for _, re := range compiled.Rule.Regexps {
		match := re.FindIndex(data)
		if match == nil {
			return
		}
		if earliest == -1 || match[0] < earliest {
			earliest, earliestEnd = match[0], match[1]
		}
	}
	if earliest < 0 || !e.qualifies(r, data[earliest:earliestEnd]) {
		return
	}
	line, column := lines.Position(earliest)
	snippet := e.snippet(data, lines, earliest, earliestEnd, r, displayPath)
	finding := e.makeFinding(r, displayPath, line, column, snippet)
	finding.Fingerprint = fingerprint(r.ID, displayPath, string(data[earliest:earliestEnd]))
	addFinding(findings, seen, finding, e.opts.MaxFindingsPerFile)
}

func (e *Engine) qualifies(r *rule.Rule, match []byte) bool {
	if r.MinLength > 0 && len(match) < r.MinLength {
		return false
	}
	if r.MinEntropy > 0 && textutil.ShannonEntropy(string(match)) < r.MinEntropy {
		return false
	}
	return true
}

func (e *Engine) makeFinding(r *rule.Rule, displayPath string, line, column int, snippet string) model.Finding {
	finding := model.Finding{
		RuleID:      r.ID,
		Title:       r.Title,
		Severity:    r.Severity,
		Category:    r.Category,
		Confidence:  r.Confidence,
		Scanner:     e.opts.Scanner,
		File:        displayPath,
		Line:        line,
		Column:      column,
		Snippet:     snippet,
		Message:     r.Message,
		Remediation: r.Remediation,
		References:  append([]string(nil), r.References...),
		Tags:        append([]string(nil), r.Tags...),
	}
	if finding.Message == "" {
		finding.Message = r.Title
	}
	return finding
}

func addFinding(findings *[]model.Finding, seen map[string]struct{}, finding model.Finding, limit int) bool {
	if len(*findings) >= limit {
		return false
	}
	finding.EnsureFingerprint()
	if _, ok := seen[finding.Fingerprint]; ok {
		return true
	}
	seen[finding.Fingerprint] = struct{}{}
	*findings = append(*findings, finding)
	return true
}

func fingerprint(ruleID, path, match string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{ruleID, filepath.ToSlash(path), strings.TrimSpace(match)}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// isText applies a conservative binary check to avoid scanning opaque blobs.
func isText(data []byte) bool {
	const probe = 8192
	limit := len(data)
	if limit > probe {
		limit = probe
	}
	for i := 0; i < limit; i++ {
		if data[i] == 0 {
			return false
		}
	}
	return true
}

func (e *Engine) snippet(data []byte, lines *textutil.LineIndex, start, end int, r *rule.Rule, displayPath string) string {
	lineStart := start
	for lineStart > 0 && data[lineStart-1] != '\n' {
		lineStart--
	}
	lineEnd := end
	for lineEnd < len(data) && data[lineEnd] != '\n' {
		lineEnd++
	}
	prefix := strings.TrimSpace(string(data[lineStart:start]))
	matched := string(data[start:end])
	suffix := strings.TrimSpace(string(data[end:lineEnd]))
	if r.Category == "secrets" && e.opts.RedactSecrets {
		matched = "[REDACTED]"
	}
	var b strings.Builder
	if prefix != "" {
		b.WriteString(prefix)
		b.WriteString(" ")
	}
	b.WriteString(matched)
	if suffix != "" {
		b.WriteString(" ")
		b.WriteString(suffix)
	}
	text := strings.TrimSpace(b.String())
	if e.opts.MaxSnippet > 0 && len(text) > e.opts.MaxSnippet {
		text = text[:e.opts.MaxSnippet] + "..."
	}
	return text
}

// Describe returns a short human summary of the engine.
func (e *Engine) Describe() string {
	if e == nil {
		return "0 rules"
	}
	return fmt.Sprintf("%d rules", len(e.rules))
}

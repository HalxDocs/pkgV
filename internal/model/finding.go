package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
)

// Finding is one suspicious observation produced by a scanner.
type Finding struct {
	RuleID      string   `json:"rule_id" yaml:"rule_id"`
	Title       string   `json:"title" yaml:"title"`
	Severity    Severity `json:"severity" yaml:"severity"`
	Category    string   `json:"category" yaml:"category"`
	Confidence  string   `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	Scanner     string   `json:"scanner" yaml:"scanner"`
	File        string   `json:"file" yaml:"file"`
	Line        int      `json:"line,omitempty" yaml:"line,omitempty"`
	Column      int      `json:"column,omitempty" yaml:"column,omitempty"`
	Snippet     string   `json:"snippet,omitempty" yaml:"snippet,omitempty"`
	Message     string   `json:"message" yaml:"message"`
	Remediation string   `json:"remediation,omitempty" yaml:"remediation,omitempty"`
	References  []string `json:"references,omitempty" yaml:"references,omitempty"`
	Tags        []string `json:"tags,omitempty" yaml:"tags,omitempty"`
	Fingerprint string   `json:"fingerprint" yaml:"fingerprint"`
	// RiskScore is a 0-100 composite computed at finalize time from
	// severity, confidence, and the capabilities implied by the rule.
	RiskScore int `json:"risk_score,omitempty" yaml:"risk_score,omitempty"`
	// Capabilities names what the flagged code can do (exec, network,
	// persistence, credential-access, ...) for triage and correlation.
	Capabilities []string `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
}

// Location returns a compact file:line:column location.
func (f Finding) Location() string {
	if f.File == "" {
		return "-"
	}
	location := filepath.ToSlash(f.File)
	if f.Line > 0 {
		location = fmt.Sprintf("%s:%d", location, f.Line)
		if f.Column > 0 {
			location = fmt.Sprintf("%s:%d", location, f.Column)
		}
	}
	return location
}

// EnsureFingerprint computes a stable identity for de-duplication and baselines.
func (f *Finding) EnsureFingerprint() {
	if f.Fingerprint != "" {
		return
	}
	material := strings.Join([]string{
		f.RuleID,
		filepath.ToSlash(f.File),
		strings.TrimSpace(f.Snippet),
		f.Message,
	}, "\x00")
	sum := sha256.Sum256([]byte(material))
	f.Fingerprint = hex.EncodeToString(sum[:])
}

// Clone returns a deep-enough copy for reporting.
func (f Finding) Clone() Finding {
	copy := f
	copy.References = append([]string(nil), f.References...)
	copy.Tags = append([]string(nil), f.Tags...)
	return copy
}

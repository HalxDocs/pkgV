package model

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Severity ranks how urgently a finding should be reviewed.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

// String returns the lower-case severity name.
func (s Severity) String() string {
	if int(s) < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity converts a string into a Severity.
func ParseSeverity(value string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "info", "informational", "note":
		return SeverityInfo, nil
	case "low", "minor":
		return SeverityLow, nil
	case "medium", "moderate", "warning", "warn":
		return SeverityMedium, nil
	case "high", "major", "error":
		return SeverityHigh, nil
	case "critical", "severe", "blocker":
		return SeverityCritical, nil
	default:
		return SeverityInfo, fmt.Errorf("unknown severity %q", value)
	}
}

// MustParseSeverity is ParseSeverity for trusted, embedded values.
func MustParseSeverity(value string) Severity {
	s, err := ParseSeverity(value)
	if err != nil {
		panic(err)
	}
	return s
}

// MarshalJSON encodes severity as its string form.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON decodes severity from a string.
func (s *Severity) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	parsed, err := ParseSeverity(value)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// MarshalYAML encodes severity as its string form.
func (s Severity) MarshalYAML() (any, error) {
	return s.String(), nil
}

// UnmarshalYAML decodes severity from a YAML scalar.
func (s *Severity) UnmarshalYAML(node *yaml.Node) error {
	parsed, err := ParseSeverity(node.Value)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// AtLeast reports whether s is at least as severe as threshold.
func (s Severity) AtLeast(threshold Severity) bool {
	return s >= threshold
}

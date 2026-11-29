package model

import (
	"sort"
	"time"
)

// SchemaVersion identifies the JSON report schema.
const SchemaVersion = "1.0"

// ScanError records a non-fatal problem encountered during a scan.
type ScanError struct {
	Scanner string `json:"scanner"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

// Stats summarizes scanning work.
type Stats struct {
	FilesScanned int   `json:"files_scanned"`
	FilesSkipped int   `json:"files_skipped"`
	BytesScanned int64 `json:"bytes_scanned"`
	Findings     int   `json:"findings"`
}

// Report is the complete result of one pkgV invocation.
type Report struct {
	SchemaVersion string      `json:"schema_version"`
	Tool          string      `json:"tool"`
	Version       string      `json:"version"`
	StartedAt     time.Time   `json:"started_at"`
	DurationMS    int64       `json:"duration_ms"`
	Roots         []string    `json:"roots"`
	Scanners      []string    `json:"scanners"`
	Stats         Stats       `json:"stats"`
	Findings      []Finding   `json:"findings"`
	Components    []Component `json:"components,omitempty"`
	Errors        []ScanError `json:"errors,omitempty"`
}

// Component is one dependency discovered in a manifest, for SBOM output
// and vulnerability lookup. Version is the declared spec; CleanVersion is
// the best-effort pinned version extracted from it ("" when unpinned).
type Component struct {
	Name         string `json:"name" yaml:"name"`
	Version      string `json:"version,omitempty" yaml:"version,omitempty"`
	CleanVersion string `json:"clean_version,omitempty" yaml:"clean_version,omitempty"`
	Ecosystem    string `json:"ecosystem" yaml:"ecosystem"`
	PURL         string `json:"purl,omitempty" yaml:"purl,omitempty"`
	SourceFile   string `json:"source_file,omitempty" yaml:"source_file,omitempty"`
}

// NewReport creates an empty, well-formed report.
func NewReport(version string, roots, scanners []string) *Report {
	return &Report{
		SchemaVersion: SchemaVersion,
		Tool:          "pkgv",
		Version:       version,
		StartedAt:     time.Now().UTC(),
		Roots:         append([]string(nil), roots...),
		Scanners:      append([]string(nil), scanners...),
		Findings:      []Finding{},
	}
}

// Finalize sorts findings and fills in derived statistics.
func (r *Report) Finalize() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
	for i := range r.Findings {
		r.Findings[i].EnsureFingerprint()
		r.Findings[i].Score()
	}
	r.Stats.Findings = len(r.Findings)
	if !r.StartedAt.IsZero() {
		r.DurationMS = time.Since(r.StartedAt).Milliseconds()
	}
}

// Counts returns the number of findings at each severity.
func (r *Report) Counts() map[Severity]int {
	counts := make(map[Severity]int, 5)
	for _, finding := range r.Findings {
		counts[finding.Severity]++
	}
	return counts
}

// HighestSeverity returns the highest severity in the report.
func (r *Report) HighestSeverity() Severity {
	highest := SeverityInfo
	for _, finding := range r.Findings {
		if finding.Severity > highest {
			highest = finding.Severity
		}
	}
	return highest
}

// AddFinding appends a finding, assigning its fingerprint.
func (r *Report) AddFinding(finding Finding) {
	finding.EnsureFingerprint()
	r.Findings = append(r.Findings, finding)
}

// AddError appends a non-fatal error.
func (r *Report) AddError(scanner, path string, err error) {
	if err == nil {
		return
	}
	r.Errors = append(r.Errors, ScanError{Scanner: scanner, Path: path, Message: err.Error()})
}

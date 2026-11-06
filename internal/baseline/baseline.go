// Package baseline stores accepted finding fingerprints so repeat scans can
// focus on new regressions.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/HalxDocs/pkgV/internal/model"
)

// Version is the baseline schema version.
const Version = "1"

// Baseline is a set of accepted finding fingerprints.
type Baseline struct {
	Version      string    `json:"version"`
	GeneratedAt  time.Time `json:"generated_at"`
	Fingerprints []string  `json:"fingerprints"`
	index        map[string]struct{}
}

// New creates a baseline from a report.
func New(report *model.Report) *Baseline {
	set := make(map[string]struct{}, len(report.Findings))
	for _, finding := range report.Findings {
		if finding.Fingerprint != "" {
			set[finding.Fingerprint] = struct{}{}
		}
	}
	fingerprints := make([]string, 0, len(set))
	for fingerprint := range set {
		fingerprints = append(fingerprints, fingerprint)
	}
	sort.Strings(fingerprints)
	return &Baseline{
		Version:      Version,
		GeneratedAt:  time.Now().UTC(),
		Fingerprints: fingerprints,
		index:        set,
	}
}

// Load reads a baseline file.
func Load(path string) (*Baseline, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	if info.Size() > 32<<20 {
		return nil, errors.New("baseline file is unreasonably large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var baseline Baseline
	if err := json.Unmarshal(data, &baseline); err != nil {
		return nil, fmt.Errorf("parse baseline: %w", err)
	}
	if baseline.Version != Version {
		return nil, fmt.Errorf("unsupported baseline version %q", baseline.Version)
	}
	baseline.index = make(map[string]struct{}, len(baseline.Fingerprints))
	for _, fingerprint := range baseline.Fingerprints {
		baseline.index[fingerprint] = struct{}{}
	}
	return &baseline, nil
}

// Contains reports whether a fingerprint is accepted.
func (b *Baseline) Contains(fingerprint string) bool {
	if b == nil {
		return false
	}
	_, ok := b.index[fingerprint]
	return ok
}

// Filter removes accepted findings from a report in place.
func (b *Baseline) Filter(report *model.Report) int {
	if b == nil {
		return 0
	}
	kept := report.Findings[:0]
	removed := 0
	for _, finding := range report.Findings {
		if b.Contains(finding.Fingerprint) {
			removed++
			continue
		}
		kept = append(kept, finding)
	}
	report.Findings = kept
	return removed
}

// Save writes a baseline atomically with owner-only permissions.
func Save(path string, baseline *Baseline) error {
	if baseline == nil {
		return errors.New("nil baseline")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temp, err := os.CreateTemp(filepath.Dir(path), ".pkgv-baseline-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempName, path)
}

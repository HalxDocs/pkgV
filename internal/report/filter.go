// Package report performs post-scan filtering and de-duplication.
package report

import (
	"github.com/HalxDocs/pkgV/internal/glob"
	"github.com/HalxDocs/pkgV/internal/model"
)

// Options controls finding post-processing.
type Options struct {
	MinSeverity model.Severity
	IgnoreRules []string
	IgnorePaths []string
}

// Apply de-duplicates and filters findings in place.
func Apply(findings []model.Finding, opts Options) []model.Finding {
	ignoreRules := make(map[string]struct{}, len(opts.IgnoreRules))
	for _, id := range opts.IgnoreRules {
		ignoreRules[id] = struct{}{}
	}
	seen := make(map[string]struct{}, len(findings))
	out := findings[:0]
	for _, finding := range findings {
		if finding.Severity < opts.MinSeverity {
			continue
		}
		if _, ignored := ignoreRules[finding.RuleID]; ignored {
			continue
		}
		if len(opts.IgnorePaths) > 0 && glob.MatchAny(opts.IgnorePaths, finding.File) {
			continue
		}
		finding.EnsureFingerprint()
		if _, duplicate := seen[finding.Fingerprint]; duplicate {
			continue
		}
		seen[finding.Fingerprint] = struct{}{}
		out = append(out, finding)
	}
	return out
}

package rule

import (
	"fmt"
	"strings"

	"github.com/HalxDocs/pkgV/internal/glob"
)

// PathFilter limits which files a rule is evaluated against.
type PathFilter struct {
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
}

// Matches reports whether path is selected by the filter.
func (f PathFilter) Matches(name string) bool {
	if len(f.Include) > 0 && !glob.MatchAny(f.Include, name) {
		return false
	}
	if len(f.Exclude) > 0 && glob.MatchAny(f.Exclude, name) {
		return false
	}
	return true
}

// Validate checks every glob in the filter.
func (f PathFilter) Validate() error {
	for _, pattern := range append(append([]string(nil), f.Include...), f.Exclude...) {
		if err := glob.Validate(pattern); err != nil {
			return err
		}
	}
	return nil
}

// Describe renders the filter for rule listings.
func (f PathFilter) Describe() string {
	if len(f.Include) == 0 {
		return "all files"
	}
	parts := append([]string(nil), f.Include...)
	if len(f.Exclude) > 0 {
		parts = append(parts, "except "+strings.Join(f.Exclude, ", "))
	}
	return strings.Join(parts, ", ")
}

// String implements fmt.Stringer.
func (f PathFilter) String() string { return f.Describe() }

// ErrEmptyInclude is returned when a path rule has no include globs.
var ErrEmptyInclude = fmt.Errorf("path rules require at least one include glob")

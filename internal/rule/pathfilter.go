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

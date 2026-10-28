// Package rule defines pkgV's portable YAML detection rules.
package rule

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/HalxDocs/pkgV/internal/glob"
	"github.com/HalxDocs/pkgV/internal/model"
)

// Detection types.
const (
	TypeRegex   = "regex"
	TypeLiteral = "literal"
	TypePath    = "path"
	TypeGlob    = "glob"
)

// Match modes for multi-pattern rules.
const (
	ModeAny = "any"
	ModeAll = "all"
)

// Rule is one declarative detection. Rules are data, never executable code.

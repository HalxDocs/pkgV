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
type Rule struct {
	ID          string         `yaml:"id" json:"id"`
	Title       string         `yaml:"title" json:"title"`
	Severity    model.Severity `yaml:"severity" json:"severity"`
	Category    string         `yaml:"category" json:"category"`
	Confidence  string         `yaml:"confidence,omitempty" json:"confidence,omitempty"`
	Description string         `yaml:"description,omitempty" json:"description,omitempty"`
	Message     string         `yaml:"message,omitempty" json:"message,omitempty"`
	Type        string         `yaml:"type,omitempty" json:"type,omitempty"`
	Pattern     string         `yaml:"pattern,omitempty" json:"pattern,omitempty"`
	Patterns    []string       `yaml:"patterns,omitempty" json:"patterns,omitempty"`
	Mode        string         `yaml:"mode,omitempty" json:"mode,omitempty"`

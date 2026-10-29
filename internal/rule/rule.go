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
	Flags       string         `yaml:"flags,omitempty" json:"flags,omitempty"`
	FileTypes   []string       `yaml:"file_types,omitempty" json:"file_types,omitempty"`
	Keywords    []string       `yaml:"keywords,omitempty" json:"keywords,omitempty"`
	MinEntropy  float64        `yaml:"min_entropy,omitempty" json:"min_entropy,omitempty"`
	MinLength   int            `yaml:"min_length,omitempty" json:"min_length,omitempty"`
	Paths       PathFilter     `yaml:"paths,omitempty" json:"paths,omitempty"`
	Tags        []string       `yaml:"tags,omitempty" json:"tags,omitempty"`
	Remediation string         `yaml:"remediation,omitempty" json:"remediation,omitempty"`
	References  []string       `yaml:"references,omitempty" json:"references,omitempty"`
	Enabled     *bool          `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Source      string         `yaml:"-" json:"source,omitempty"`
}

// IsEnabled reports whether the rule is enabled (the default).
func (r *Rule) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// Normalize fills defaults and canonicalizes fields.
func (r *Rule) Normalize() {
	r.ID = strings.TrimSpace(r.ID)
	r.Title = strings.TrimSpace(r.Title)
	r.Category = strings.ToLower(strings.TrimSpace(r.Category))
	r.Confidence = strings.ToLower(strings.TrimSpace(r.Confidence))
	r.Type = strings.ToLower(strings.TrimSpace(r.Type))
	if r.Type == "" {
		r.Type = TypeRegex
	}
	if r.Mode == "" {
		r.Mode = ModeAny
	}
	r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
	if r.Confidence == "" {
		r.Confidence = "medium"
	}
	if r.Message == "" {
		r.Message = r.Title
	}
	if r.Description == "" {
		r.Description = r.Title
	}
	for i := range r.FileTypes {
		r.FileTypes[i] = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(r.FileTypes[i]), "."))
	}
	for i := range r.Keywords {
		r.Keywords[i] = strings.ToLower(strings.TrimSpace(r.Keywords[i]))
	}
}

// Validate checks a normalized rule for structural and regex errors.
func (r *Rule) Validate() error {
	r.Normalize()
	if r.ID == "" {
		return fmt.Errorf("rule id is required")
	}
	if err := validateID(r.ID); err != nil {
		return err
	}
	if r.Title == "" {
		return fmt.Errorf("%s: title is required", r.ID)
	}
	if r.Category == "" {
		return fmt.Errorf("%s: category is required", r.ID)
	}
	switch r.Confidence {
	case "low", "medium", "high":
	default:
		return fmt.Errorf("%s: confidence must be low, medium, or high", r.ID)
	}
	if err := r.Paths.Validate(); err != nil {
		return fmt.Errorf("%s: %w", r.ID, err)
	}
	if r.MinEntropy < 0 || r.MinEntropy > 8 {
		return fmt.Errorf("%s: min_entropy must be between 0 and 8", r.ID)
	}
	if r.MinLength < 0 {
		return fmt.Errorf("%s: min_length cannot be negative", r.ID)
	}
	switch r.Type {
	case TypePath, TypeGlob:
		if len(r.Paths.Include) == 0 {
			return fmt.Errorf("%s: %w", r.ID, ErrEmptyInclude)
		}
		if len(r.Patterns) > 0 || r.Pattern != "" {
			return fmt.Errorf("%s: path rules must use paths.include, not pattern", r.ID)
		}
		return nil
	case TypeRegex, TypeLiteral:
		if r.Pattern == "" && len(r.Patterns) == 0 {
			return fmt.Errorf("%s: pattern or patterns is required", r.ID)
		}
		if r.Mode != ModeAny && r.Mode != ModeAll {
			return fmt.Errorf("%s: mode must be any or all", r.ID)
		}
		if _, err := r.CompilePatterns(); err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("%s: unsupported detection type %q", r.ID, r.Type)
	}
}

func validateID(id string) error {
	if strings.HasPrefix(id, "/") || strings.HasSuffix(id, "/") || strings.Contains(id, "//") {
		return fmt.Errorf("%s: malformed rule id", id)
	}
	for _, segment := range strings.Split(id, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("%s: malformed rule id", id)
		}
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '/' {
			continue
		}
		return fmt.Errorf("%s: rule ids may contain lowercase letters, digits, dot, dash, underscore, and slash", id)
	}
	return nil
}

// PatternsList returns all patterns for a content rule.
func (r *Rule) PatternsList() []string {
	if len(r.Patterns) > 0 {
		return r.Patterns
	}
	if r.Pattern != "" {
		return []string{r.Pattern}
	}
	return nil
}

// CompilePatterns compiles the rule's content patterns.
func (r *Rule) CompilePatterns() ([]*regexp.Regexp, error) {
	raw := r.PatternsList()
	compiled := make([]*regexp.Regexp, 0, len(raw))
	for _, pattern := range raw {
		if r.Type == TypeLiteral {
			pattern = regexp.QuoteMeta(pattern)
		}
		prefix := ""
		if r.Flags != "" {
			for _, flag := range r.Flags {
				if !strings.ContainsRune("imsU", flag) {
					return nil, fmt.Errorf("%s: unsupported regex flag %q", r.ID, flag)
				}
			}
			prefix = "(?" + r.Flags + ")"
		}
		re, err := regexp.Compile(prefix + pattern)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid regex: %w", r.ID, err)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

// MatchesFileType reports whether the rule should scan a file with this base name.
func (r *Rule) MatchesFileType(base string) bool {
	if len(r.FileTypes) == 0 {
		return true
	}
	base = strings.ToLower(base)
	ext := ""
	if i := strings.LastIndex(base, "."); i >= 0 && i < len(base)-1 {
		ext = base[i+1:]
	}
	for _, want := range r.FileTypes {
		switch want {
		case "text", "all", "*":
			return true
		case base, ext:
			return true
		}
	}
	return false
}

// MatchesPath reports whether the rule's path filters allow name.
func (r *Rule) MatchesPath(name string) bool {
	return r.Paths.Matches(glob.Normalize(name))
}

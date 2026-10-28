// Package glob implements the path matching used by pkgV rules.
package glob

import (
	"fmt"
	"path"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// Normalize converts a filesystem path to the slash form used by rules.
func Normalize(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimPrefix(name, "./")
	if name == "" {
		return "."
	}
	return name
}

// Match reports whether name matches pattern. Patterns use doublestar syntax.
func Match(pattern, name string) (bool, error) {
	pattern = Normalize(pattern)
	name = Normalize(name)
	matched, err := doublestar.Match(pattern, name)
	if err != nil {
		return false, fmt.Errorf("invalid glob %q: %w", pattern, err)
	}
	if matched {
		return true, nil
	}
	// "**/foo" should also match a root-level "foo" for intuitive rules.
	if strings.HasPrefix(pattern, "**/") {
		matched, err = doublestar.Match(strings.TrimPrefix(pattern, "**/"), name)
		if err != nil {
			return false, err
		}
	}
	return matched, nil
}

// MatchAny reports whether any pattern matches name.
func MatchAny(patterns []string, name string) bool {
	for _, pattern := range patterns {
		if ok, err := Match(pattern, name); err == nil && ok {
			return true
		}
	}
	return false
}

// Validate checks that every pattern is syntactically valid.
func Validate(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("empty glob")
	}
	_, err := doublestar.Match(pattern, "probe")
	return err
}

// CleanBase returns the final component of a slash path.
func CleanBase(name string) string {
	return path.Base(Normalize(name))
}

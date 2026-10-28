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

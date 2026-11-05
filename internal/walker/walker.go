// Package walker provides a safe, ignore-aware filesystem traversal.
package walker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// DefaultDirs are never traversed by the repository scanner. They are build
// output, caches, or vendored dependency trees rather than first-party code.

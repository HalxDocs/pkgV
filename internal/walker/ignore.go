package walker

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/HalxDocs/pkgV/internal/glob"
)

// ignorePattern is one gitignore-style rule.
type ignorePattern struct {
	glob     string
	negate   bool
	dirOnly  bool
	anchored bool
	base     string // root-relative directory that owns the rule
}

// Matcher evaluates .gitignore and .pkgvignore rules lazily.
type Matcher struct {
	root       string
	respectGit bool
	extra      []ignorePattern
	cache      map[string][]ignorePattern
	mu         sync.Mutex
}

// NewMatcher creates a path matcher rooted at root.

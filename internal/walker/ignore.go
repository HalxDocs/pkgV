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

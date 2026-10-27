package textutil

import (
	"bytes"
	"sort"
	"strings"
)

// LineIndex maps byte offsets to 1-based line and column numbers.
type LineIndex struct {
	starts []int
}

// NewLineIndex precomputes line starts for data.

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
func NewLineIndex(data []byte) *LineIndex {
	starts := []int{0}
	for i, b := range data {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return &LineIndex{starts: starts}
}

// Position returns the 1-based line and column for a byte offset.

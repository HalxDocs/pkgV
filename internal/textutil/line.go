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
func (idx *LineIndex) Position(offset int) (line, column int) {
	if offset < 0 {
		offset = 0
	}
	line = sort.Search(len(idx.starts), func(i int) bool { return idx.starts[i] > offset })
	if line == 0 {
		line = 1
	}
	column = offset - idx.starts[line-1] + 1
	return line, column
}

// Snippet returns the trimmed line containing offset, capped at max runes.
func (idx *LineIndex) Snippet(data []byte, offset, max int) string {
	line, _ := idx.Position(offset)
	if line < 1 || line > len(idx.starts) {
		return ""
	}
	start := idx.starts[line-1]
	end := len(data)
	if line < len(idx.starts) {
		end = idx.starts[line] - 1
	}
	lineBytes := bytes.TrimRight(data[start:end], "\r")
	text := strings.TrimSpace(string(lineBytes))
	if max > 0 && len(text) > max {
		text = text[:max] + "..."
	}
	return text
}

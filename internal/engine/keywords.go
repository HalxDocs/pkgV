package engine

import "strings"

// keywordIndex is a compact Aho-Corasick automaton used to skip rules whose
// keywords do not occur in a file. It keeps large rule packs cheap to scan.
type keywordIndex struct {
	root   *keywordNode
	always []int
}


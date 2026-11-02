package engine

import "strings"

// keywordIndex is a compact Aho-Corasick automaton used to skip rules whose
// keywords do not occur in a file. It keeps large rule packs cheap to scan.
type keywordIndex struct {
	root   *keywordNode
	always []int
}

type keywordNode struct {
	next map[byte]*keywordNode
	fail *keywordNode
	out  []int
}


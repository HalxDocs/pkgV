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

func buildKeywordIndex(compiled []*compiledRule) *keywordIndex {
	index := &keywordIndex{root: &keywordNode{next: make(map[byte]*keywordNode)}}
	for i, cr := range compiled {
		if len(cr.Rule.Rule.Keywords) == 0 {
			index.always = append(index.always, i)
			continue
		}
		for _, keyword := range cr.Rule.Rule.Keywords {
			keyword = strings.ToLower(strings.TrimSpace(keyword))
			if keyword == "" {
				continue
			}

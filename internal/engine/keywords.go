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
			node := index.root
			for j := 0; j < len(keyword); j++ {
				b := lowerASCII(keyword[j])
				next := node.next[b]
				if next == nil {
					next = &keywordNode{next: make(map[byte]*keywordNode)}
					node.next[b] = next
				}
				node = next
			}
			node.out = append(node.out, i)
		}
	}
	index.buildFailLinks()
	return index
}

func (idx *keywordIndex) buildFailLinks() {
	queue := make([]*keywordNode, 0, 128)
	for _, child := range idx.root.next {
		child.fail = idx.root
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		if node.fail != nil {
			node.out = append(node.out, node.fail.out...)
		}
		for b, child := range node.next {
			fail := node.fail
			for fail != nil && fail.next[b] == nil {
				fail = fail.fail
			}
			if fail == nil {
				child.fail = idx.root
			} else {
				child.fail = fail.next[b]
			}
			queue = append(queue, child)
		}
	}
}

// match returns indexes of rules whose keywords occur in data.
func (idx *keywordIndex) match(data []byte) map[int]struct{} {
	matched := make(map[int]struct{}, 16)
	node := idx.root
	for _, raw := range data {
		b := lowerASCII(raw)
		for node != idx.root && node.next[b] == nil {
			node = node.fail
		}
		if next := node.next[b]; next != nil {
			node = next
		} else {
			node = idx.root
		}
		for _, ruleIndex := range node.out {
			matched[ruleIndex] = struct{}{}
		}
	}
	return matched
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

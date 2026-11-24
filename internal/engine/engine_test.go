package engine

import (
	"testing"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/rule"
	"github.com/HalxDocs/pkgV/internal/rules"
)

func setWith(t *testing.T, rs ...*rule.Rule) *rules.Set {
	t.Helper()
	s := rules.NewSet()
	for _, r := range rs {
		if err := s.Add(r, false); err != nil {
			t.Fatal(err)
		}
	}
	return s
}


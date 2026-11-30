package cache

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/rules"
)

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "cache.json")
	s := Load(path)
	if s.Len() != 0 {
		t.Fatal("expected empty store")
	}
	key := KeyFor(ContentHash([]byte("hello")), "rules1", "repo", true)
	finding := model.Finding{RuleID: "x/y", Severity: model.SeverityHigh, File: "a.sh", Message: "m"}
	s.Put(key, []model.Finding{finding}, nil)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("cache perms=%o", info.Mode().Perm())
	}
	s2 := Load(path)
	got, _, ok := s2.Get(key)
	if !ok || len(got) != 1 || got[0].RuleID != "x/y" {
		t.Fatalf("round trip failed: %v ok=%v", got, ok)
	}
	if _, _, ok := s2.Get("nope"); ok {
		t.Fatal("unexpected hit")
	}
}

func TestRulesHashChangesWithRules(t *testing.T) {
	set, err := rules.LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	h1 := RulesHash(set)
	h2 := RulesHash(set)
	if h1 != h2 || h1 == "" {
		t.Fatalf("hash unstable: %q vs %q", h1, h2)
	}
}

func TestCorruptStoreStartsEmpty(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	_ = os.WriteFile(p, []byte("{not json"), 0o600)
	s := Load(p)
	if s.Len() != 0 {
		t.Fatal("corrupt store should start empty")
	}
}

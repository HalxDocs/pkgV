package depgraph

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBuildNpmGraphAndBlastRadius(t *testing.T) {
	dir := t.TempDir()
	lock := `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{
		"":{"name":"app","version":"1.0.0","dependencies":{"express":"^4.0.0"}},
		"node_modules/express":{"version":"4.19.0"},
		"node_modules/express/node_modules/debug":{"version":"2.6.9"},
		"node_modules/debug":{"version":"4.3.4"}
	}}`
	writeFile(t, dir, "package-lock.json", lock)
	g, _, err := Build(context.Background(), []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes) == 0 {
		t.Fatal("no nodes")
	}
	blast := g.BlastRadius("debug")
	foundExpress := false
	for _, id := range blast {
		if strings.Contains(id, "express") {
			foundExpress = true
		}
	}
	if !foundExpress {
		t.Fatalf("blast radius for debug should include express: %v (nodes=%v)", blast, g.SortedNodes())
	}
	dot := g.RenderDOT()
	if !strings.Contains(dot, "->") {
		t.Fatalf("dot missing edges:\n%s", dot)
	}
	mermaid := g.RenderMermaid()
	if !strings.Contains(mermaid, "-->") {
		t.Fatalf("mermaid missing edges:\n%s", mermaid)
	}
}

func TestCargoCycleDetection(t *testing.T) {
	dir := t.TempDir()
	lock := `
[[package]]
name = "aaa"
version = "1.0.0"
dependencies = [
 "bbb 1.0.0",
]
[[package]]
name = "bbb"
version = "1.0.0"
dependencies = [
 "aaa 1.0.0",
]
`
	writeFile(t, dir, "Cargo.lock", lock)
	g, _, err := Build(context.Background(), []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	cycles := g.Cycles(5)
	if len(cycles) == 0 {
		t.Fatalf("expected a cycle, nodes=%v edges=%v", g.SortedNodes(), g.SortedEdges())
	}
	blast := g.BlastRadius("aaa")
	if len(blast) == 0 {
		t.Fatalf("expected blast radius for aaa")
	}
}

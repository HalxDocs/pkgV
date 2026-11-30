package deps

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReconcileGo(t *testing.T) {
	dir := t.TempDir()
	mod := "module example.com/x\nrequire example.com/present v1.0.0\nrequire example.com/missing v2.0.0\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := "example.com/present v1.0.0 h1:abc=\nexample.com/present v1.0.0/go.mod h1:def=\n"
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(sum), 0o644); err != nil {
		t.Fatal(err)
	}
	got := scanDir(t, dir)
	if !got["deps/lock-drift-unresolved"] {
		t.Fatalf("expected go drift finding, got %v", got)
	}
}

func TestReconcileCargo(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "Cargo.toml", "[dependencies]\nserde = \"1\"\nghost = \"1\"\nlocal = { path = \"../local\" }\n")
	write(t, dir, "Cargo.lock", "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n")
	got := scanDir(t, dir)
	if !got["deps/lock-drift-unresolved"] {
		t.Fatalf("expected cargo drift finding, got %v", got)
	}
}

func TestReconcileComposer(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "composer.json", `{"require":{"php":">=8.0","monolog/monolog":"^3.0","ghost/pkg":"^1.0"}}`)
	write(t, dir, "composer.lock", `{"packages":[{"name":"monolog/monolog","version":"3.5.0"}],"packages-dev":[]}`)
	got := scanDir(t, dir)
	if !got["deps/lock-drift-unresolved"] {
		t.Fatalf("expected composer drift finding, got %v", got)
	}
}

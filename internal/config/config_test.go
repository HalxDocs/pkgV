package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseByteSize(t *testing.T) {
	cases := map[string]int64{"2MiB": 2 << 20, "512KB": 512 << 10, "1024": 1024, "1GiB": 1 << 30, "10b": 10}
	for in, want := range cases {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("%s=%d,%v want %d", in, got, err, want)
		}
	}
	if _, err := ParseByteSize("nope"); err == nil {
		t.Fatal("expected error")
	}
}

func TestNormalizeScanners(t *testing.T) {
	got := NormalizeScanners([]string{"all", "repo"})
	if len(got) != 4 {
		t.Fatalf("all expansion: %v", got)
	}
	got = NormalizeScanners([]string{"Repo", "repo", "npm"})
	if len(got) != 2 {
		t.Fatalf("dedupe: %v", got)
	}
}

func TestLoadAndDiscover(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".pkgv.yaml")
	if err := os.WriteFile(p, []byte("severity: high\nfail_on: critical\nformat: json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Format != "json" || cfg.FailOn.String() != "critical" {
		t.Fatalf("loaded: %+v", cfg)
	}
	sub := filepath.Join(dir, "a", "b")
	_ = os.MkdirAll(sub, 0o755)
	if Discover(sub) != p {
		t.Fatalf("discover=%s want %s", Discover(sub), p)
	}
}

func TestDefaultValidates(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestExpandHome(t *testing.T) {
	home, _ := os.UserHomeDir()
	if ExpandHome("~/x") != filepath.Join(home, "x") {
		t.Fatal("expand")
	}
	if ExpandHome("/abs") != "/abs" {
		t.Fatal("abs passthrough")
	}
}

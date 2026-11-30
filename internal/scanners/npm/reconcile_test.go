package npm

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/HalxDocs/pkgV/internal/scanner"
)

func TestNpmLockDrift(t *testing.T) {
	dir := t.TempDir()
	pkg := `{"name":"app","version":"1.0.0","dependencies":{"express":"^4.0.0","ghost":"^1.0.0"}}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"express":"^4.0.0","phantom":"^9.9.9"}},"node_modules/express":{"version":"4.19.0","resolved":"https://registry.npmjs.org/express/-/express-4.19.0.tgz","integrity":"sha512-x"}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Scanner{}.Scan(context.Background(), scanner.Options{Roots: []string{dir}, NpmGlobal: false, IncludeHidden: true, RespectGitignore: false})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, f := range res.Findings {
		ids[f.RuleID] = true
	}
	for _, want := range []string{"npm/lock-drift-missing", "npm/lock-drift-phantom", "npm/lock-drift-unresolved"} {
		if !ids[want] {
			t.Errorf("missing %s in %v", want, ids)
		}
	}
}

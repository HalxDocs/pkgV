package baseline

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/HalxDocs/pkgV/internal/model"
)

func TestSaveLoadFilter(t *testing.T) {
	r := model.NewReport("dev", nil, nil)
	r.AddFinding(model.Finding{RuleID: "a/b", Severity: model.SeverityHigh, File: "x.sh", Message: "m"})
	r.Finalize()
	bl := New(r)
	if len(bl.Fingerprints) != 1 {
		t.Fatalf("fingerprints: %v", bl.Fingerprints)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "baseline.json")
	if err := Save(p, bl); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
		t.Fatalf("perms %o", info.Mode().Perm())
	}
	loaded, err := Load(p)
	if err != nil {

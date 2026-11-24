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

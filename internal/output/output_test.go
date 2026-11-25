package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/HalxDocs/pkgV/internal/model"
)

func sampleReport() *model.Report {
	r := model.NewReport("test", []string{"."}, []string{"repo"})
	r.AddFinding(model.Finding{RuleID: "shell/curl-pipe-shell", Title: "Download piped to shell", Severity: model.SeverityCritical, Category: "execution", Scanner: "repo", File: "bad.sh", Line: 2, Message: "Download piped to shell", Fingerprint: "abc123"})
	r.Finalize()
	return r
}

func TestFormats(t *testing.T) {
	for _, format := range []string{"table", "json", "jsonl", "sarif", "markdown", "csv"} {
		var buf bytes.Buffer
		if err := Write(sampleReport(), Options{Format: format, Writer: &buf}); err != nil {
			t.Fatalf("%s: %v", format, err)
		}

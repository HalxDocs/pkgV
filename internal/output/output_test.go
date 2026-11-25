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
		if buf.Len() == 0 {
			t.Fatalf("%s produced no output", format)
		}
		if format == "json" {
			var r model.Report
			if err := json.Unmarshal(buf.Bytes(), &r); err != nil {
				t.Fatalf("json invalid: %v", err)
			}
		}
		if format == "sarif" && !strings.Contains(buf.String(), "shell/curl-pipe-shell") {
			t.Fatal("sarif missing rule id")
		}
		if format == "csv" && !strings.HasPrefix(buf.String(), "severity,") {
			t.Fatal("csv header")
		}
	}
}

func TestUnsupportedFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(sampleReport(), Options{Format: "yaml", Writer: &buf}); err == nil {
		t.Fatal("expected error")
	}
}

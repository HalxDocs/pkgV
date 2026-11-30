package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/HalxDocs/pkgV/internal/model"
)

func TestCycloneDX(t *testing.T) {
	r := model.NewReport("test", []string{"."}, []string{"npm", "deps"})
	r.Components = []model.Component{
		{Name: "lodash", Version: "^4.17.21", CleanVersion: "4.17.21", Ecosystem: "npm", PURL: "pkg:npm/lodash@4.17.21", SourceFile: "package.json"},
		{Name: "lodash", Version: "^4.17.21", CleanVersion: "4.17.21", Ecosystem: "npm", PURL: "pkg:npm/lodash@4.17.21"},
		{Name: "requests", CleanVersion: "2.31.0", Ecosystem: "PyPI", PURL: "pkg:pypi/requests@2.31.0"},
	}
	r.Finalize()
	var buf bytes.Buffer
	if err := Write(r, Options{Format: "cyclonedx", Writer: &buf}); err != nil {
		t.Fatal(err)
	}
	var bom map[string]any
	if err := json.Unmarshal(buf.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.5" {
		t.Fatalf("bom header: %v", bom)
	}
	if !strings.Contains(buf.String(), "pkg:pypi/requests@2.31.0") {
		t.Fatal("missing requests component")
	}
	// duplicates must be collapsed
	if strings.Count(buf.String(), "pkg:npm/lodash@4.17.21") != 1 {
		t.Fatalf("duplicate lodash component: %s", buf.String())
	}
}

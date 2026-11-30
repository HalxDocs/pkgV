package output

import (
	"encoding/json"
	"fmt"

	"github.com/HalxDocs/pkgV/internal/model"
)

type cdxBOM struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Metadata    cdxMetadata `json:"metadata"`
	Components  []cdxComp   `json:"components"`
}

type cdxMetadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     []cdxTool `json:"tools"`
}

type cdxTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxComp struct {
	Type       string    `json:"type"`
	Name       string    `json:"name"`
	Version    string    `json:"version,omitempty"`
	PURL       string    `json:"purl,omitempty"`
	BOMRef     string    `json:"bom-ref,omitempty"`
	Properties []cdxProp `json:"properties,omitempty"`
}

type cdxProp struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func writeCycloneDX(report *model.Report, opts Options) error {
	bom := cdxBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Metadata: cdxMetadata{
			Timestamp: report.StartedAt.Format("2006-01-02T15:04:05Z"),
			Tools:     []cdxTool{{Vendor: "HalxDocs", Name: "pkgV", Version: report.Version}},
		},
	}
	seen := map[string]struct{}{}
	for _, c := range report.Components {
		key := c.Ecosystem + "\x00" + c.Name + "\x00" + c.CleanVersion
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		comp := cdxComp{Type: "library", Name: c.Name, Version: c.CleanVersion, PURL: c.PURL}
		if comp.PURL == "" && c.Version != "" {
			comp.PURL = "pkg:generic/" + c.Name + "@" + c.CleanVersion
		}
		comp.BOMRef = fmt.Sprintf("%s:%s@%s", c.Ecosystem, c.Name, c.CleanVersion)
		props := []cdxProp{{Name: "pkgv:ecosystem", Value: c.Ecosystem}}
		if c.Version != "" && c.Version != c.CleanVersion {
			props = append(props, cdxProp{Name: "pkgv:declared-version", Value: c.Version})
		}
		if c.SourceFile != "" {
			props = append(props, cdxProp{Name: "pkgv:source-file", Value: c.SourceFile})
		}
		comp.Properties = props
		bom.Components = append(bom.Components, comp)
	}
	if bom.Components == nil {
		bom.Components = []cdxComp{}
	}
	encoder := json.NewEncoder(opts.Writer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(bom)
}

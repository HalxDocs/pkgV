// Package osvquery optionally checks discovered components against the
// OSV vulnerability database (https://osv.dev). It is off by default:
// enabling it sends package names+versions to osv.dev over HTTPS.
package osvquery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/HalxDocs/pkgV/internal/model"
)

// DefaultBaseURL is the public OSV API endpoint.
const DefaultBaseURL = "https://api.osv.dev"

// Vuln is one vulnerability affecting a component.
type Vuln struct {
	ID      string `json:"id"`
	Summary string `json:"summary,omitempty"`
}

// ecosystemMap translates pkgV component ecosystems to OSV ecosystem names.
var ecosystemMap = map[string]string{
	"npm":       "npm",
	"PyPI":      "PyPI",
	"Go":        "Go",
	"crates.io": "crates.io",
	"Packagist": "Packagist",
	"Maven":     "Maven",
	"NuGet":     "NuGet",
	"RubyGems":  "RubyGems",
}

type query struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

type batchRequest struct {
	Queries []query `json:"queries"`
}

type batchResponse struct {
	Results []struct {
		Vulns []Vuln `json:"vulns"`
	} `json:"results"`
}

// QueryBatch returns, per input component index, the vulnerabilities OSV
// reports. Components without a clean pinned version or known ecosystem
// are skipped (index absent from the result).
func QueryBatch(ctx context.Context, client *http.Client, baseURL string, comps []model.Component) (map[int][]Vuln, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	type pending struct {
		index int
		q     query
	}
	var pend []pending
	for i, c := range comps {
		eco, ok := ecosystemMap[c.Ecosystem]
		if !ok || c.CleanVersion == "" || c.Name == "" {
			continue
		}
		var q query
		q.Package.Name = c.Name
		q.Package.Ecosystem = eco
		q.Version = c.CleanVersion
		pend = append(pend, pending{index: i, q: q})
	}
	results := map[int][]Vuln{}
	const chunk = 500
	for start := 0; start < len(pend); start += chunk {
		end := start + chunk
		if end > len(pend) {
			end = len(pend)
		}
		batch := pend[start:end]
		reqBody := batchRequest{}
		for _, p := range batch {
			reqBody.Queries = append(reqBody.Queries, p.q)
		}
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return results, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/querybatch", bytes.NewReader(payload))
		if err != nil {
			return results, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return results, fmt.Errorf("osv query: %w", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return results, fmt.Errorf("osv query: %s: %s", resp.Status, string(body))
		}
		var br batchResponse
		if err := json.Unmarshal(body, &br); err != nil {
			return results, fmt.Errorf("osv decode: %w", err)
		}
		for j, r := range br.Results {
			if j >= len(batch) {
				break
			}
			if len(r.Vulns) > 0 {
				results[batch[j].index] = r.Vulns
			}
		}
	}
	return results, nil
}

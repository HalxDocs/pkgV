package osvquery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/HalxDocs/pkgV/internal/model"
)

func TestQueryBatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			t.Errorf("path=%s", r.URL.Path)
		}
		var req batchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		if len(req.Queries) != 2 {
			t.Errorf("expected 2 queries (unpinned skipped), got %d", len(req.Queries))
		}
		resp := batchResponse{}
		resp.Results = make([]struct {
			Vulns []Vuln `json:"vulns"`
		}, len(req.Queries))
		resp.Results[0].Vulns = []Vuln{{ID: "GHSA-test-1", Summary: "bad thing"}}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	comps := []model.Component{
		{Name: "lodash", Ecosystem: "npm", CleanVersion: "4.17.20"},
		{Name: "requests", Ecosystem: "PyPI", CleanVersion: "2.31.0"},
		{Name: "floating", Ecosystem: "npm", CleanVersion: ""},
		{Name: "mystery", Ecosystem: "unknown-eco", CleanVersion: "1.0"},
	}
	hits, err := QueryBatch(context.Background(), srv.Client(), srv.URL, comps)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits[0]) != 1 || hits[0][0].ID != "GHSA-test-1" {
		t.Fatalf("hits=%+v", hits)
	}
	if _, ok := hits[1]; ok {
		t.Fatalf("second component should have no vulns: %+v", hits)
	}
}

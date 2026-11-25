package model

import (
	"encoding/json"
	"testing"
)

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{"critical": SeverityCritical, "HIGH": SeverityHigh, "warn": SeverityMedium, "low": SeverityLow, "info": SeverityInfo}
	for in, want := range cases {
		got, err := ParseSeverity(in)
		if err != nil || got != want {
			t.Errorf("ParseSeverity(%q)=%v,%v want %v", in, got, err, want)
		}
	}
	if _, err := ParseSeverity("bogus"); err == nil {
		t.Fatal("expected error")
	}
}

func TestSeverityJSONRoundTrip(t *testing.T) {
	b, _ := json.Marshal(Finding{RuleID: "x/y", Severity: SeverityHigh})
	var f Finding
	if err := json.Unmarshal(b, &f); err != nil || f.Severity != SeverityHigh {
		t.Fatalf("round trip failed: %v %+v", err, f)
	}
}

func TestReportFinalizeSortsAndFingerprints(t *testing.T) {
	r := NewReport("dev", []string{"."}, []string{"repo"})
	r.AddFinding(Finding{RuleID: "a/low", Severity: SeverityLow, File: "b.txt", Message: "m"})
	r.AddFinding(Finding{RuleID: "z/high", Severity: SeverityHigh, File: "a.txt", Message: "m"})
	r.Finalize()
	if len(r.Findings) != 2 || r.Findings[0].Severity != SeverityHigh {
		t.Fatalf("sort failed: %+v", r.Findings)
	}
	if r.Findings[0].Fingerprint == "" || r.Stats.Findings != 2 {
		t.Fatalf("fingerprint/stats: %+v %+v", r.Findings[0], r.Stats)
	}
	if r.HighestSeverity() != SeverityHigh {
		t.Fatal("highest severity")
	}
	c := r.Counts()
	if c[SeverityHigh] != 1 || c[SeverityLow] != 1 {
		t.Fatalf("counts: %v", c)
	}
}

func TestFindingLocation(t *testing.T) {
	f := Finding{File: "a/b.sh", Line: 3, Column: 5}
	if f.Location() != "a/b.sh:3:5" {
		t.Fatalf("got %s", f.Location())
	}
}

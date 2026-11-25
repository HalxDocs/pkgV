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


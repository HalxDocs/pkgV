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


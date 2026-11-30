package model

import "testing"

func TestScoreAndCapabilities(t *testing.T) {
	f := Finding{RuleID: "shell/curl-pipe-shell", Title: "Download piped to shell", Category: "execution", Severity: SeverityCritical, Confidence: "high", Scanner: "repo"}
	f.Score()
	if f.RiskScore < 90 || f.RiskScore > 100 {
		t.Fatalf("risk score=%d", f.RiskScore)
	}
	has := map[string]bool{}
	for _, c := range f.Capabilities {
		has[c] = true
	}
	if !has["code-execution"] || !has["network-egress"] {
		t.Fatalf("capabilities=%v", f.Capabilities)
	}
	low := Finding{RuleID: "x/y", Severity: SeverityLow, Confidence: "low"}
	low.Score()
	if low.RiskScore >= 40 {
		t.Fatalf("low risk score too high: %d", low.RiskScore)
	}
}

func TestCleanVersionOf(t *testing.T) {
	cases := map[string]string{
		"^4.19.2": "4.19.2", "==2.31.0": "2.31.0", ">=1.0,<2": "1.0",
		"v1.2.3": "1.2.3", "*": "", "latest": "", "": "",
		"git+https://github.com/x/y": "", "~1.2": "1.2",
	}
	for in, want := range cases {
		if got := CleanVersionOf(in); got != want {
			t.Errorf("CleanVersionOf(%q)=%q want %q", in, got, want)
		}
	}
}

func TestReportComponentsField(t *testing.T) {
	r := NewReport("dev", nil, nil)
	r.Components = append(r.Components, Component{Name: "lodash", Version: "^4.17.21", CleanVersion: CleanVersionOf("^4.17.21"), Ecosystem: "npm", PURL: "pkg:npm/lodash@4.17.21"})
	r.Finalize()
	if len(r.Components) != 1 || r.Components[0].CleanVersion != "4.17.21" {
		t.Fatalf("components=%+v", r.Components)
	}
}

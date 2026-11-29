package model

import "strings"

// capabilityRules maps rule/title keywords to analyst-facing capabilities.
// This is a taxonomy for triage, not a severity claim on its own.
var capabilityRules = []struct {
	needle string
	cap    string
}{
	{"exec", "code-execution"},
	{"eval", "code-execution"},
	{"shell", "code-execution"},
	{"process", "process-control"},
	{"download", "network-egress"},
	{"curl", "network-egress"},
	{"wget", "network-egress"},
	{"remote", "network-egress"},
	{"webhook", "network-egress"},
	{"exfiltrat", "data-exfiltration"},
	{"env-", "credential-access"},
	{"secret", "credential-access"},
	{"password", "credential-access"},
	{"private-key", "credential-access"},
	{"ssh-key", "credential-access"},
	{"token", "credential-access"},
	{"ld-preload", "process-injection"},
	{"injection", "process-injection"},
	{"keylog", "input-capture"},
	{"miner", "resource-abuse"},
	{"stratum", "resource-abuse"},
	{"cron", "persistence"},
	{"persistence", "persistence"},
	{"systemd", "persistence"},
	{"authorized_keys", "persistence"},
	{"launchd", "persistence"},
	{"autostart", "persistence"},
	{"hook", "persistence"},
	{"deserial", "unsafe-deserialization"},
	{"pickle", "unsafe-deserialization"},
	{"unserial", "unsafe-deserialization"},
	{"marshal", "unsafe-deserialization"},
	{"prompt", "agent-manipulation"},
	{"mcp", "agent-tool-access"},
	{"docker-socket", "host-escape"},
	{"privileged", "host-escape"},
	{"setuid", "privilege-escalation"},
	{"path-", "privilege-escalation"},
	{"typosquat", "supply-chain-impersonation"},
	{"lifecycle", "install-time-execution"},
	{"install-script", "install-time-execution"},
	{"build-script", "build-time-execution"},
	{"obfuscat", "evasion"},
	{"packed", "evasion"},
	{"entropy", "evasion"},
	{"tls", "network-security-bypass"},
	{"ssl", "network-security-bypass"},
	{"verify-false", "network-security-bypass"},
	{"insecure", "network-security-bypass"},
}

// CapabilitiesFor derives capabilities from a rule id, title, and category.
func CapabilitiesFor(ruleID, title, category string) []string {
	hay := strings.ToLower(ruleID + " " + title + " " + category)
	seen := map[string]struct{}{}
	var out []string
	for _, r := range capabilityRules {
		if strings.Contains(hay, r.needle) {
			if _, ok := seen[r.cap]; !ok {
				seen[r.cap] = struct{}{}
				out = append(out, r.cap)
			}
		}
	}
	return out
}

// Score computes (once, idempotently) the finding's capabilities and
// 0-100 risk score: severity base + confidence + capability breadth.
func (f *Finding) Score() {
	if len(f.Capabilities) == 0 {
		f.Capabilities = CapabilitiesFor(f.RuleID, f.Title, f.Category)
	}
	base := map[Severity]int{
		SeverityInfo: 5, SeverityLow: 20, SeverityMedium: 45,
		SeverityHigh: 70, SeverityCritical: 90,
	}[f.Severity]
	score := base
	switch strings.ToLower(f.Confidence) {
	case "high":
		score += 10
	case "medium":
		score += 5
	}
	score += len(f.Capabilities) * 3
	if f.Scanner == "history" {
		score += 5 // committed-and-forgotten code deserves extra attention
	}
	if f.File != "" && (strings.Contains(f.File, "!decoded") || strings.Contains(f.File, "!strings")) {
		score += 3 // obfuscated/packed context
	}
	if score > 100 {
		score = 100
	}
	f.RiskScore = score
}

// CleanVersionOf extracts a pinned version from a declared spec such as
// "^4.19.2", ">=1.0,<2", "==2.31.0", "v1.2.3", or a bare "1.2.3".
func CleanVersionOf(spec string) string {
	spec = strings.TrimSpace(spec)
	// take the first comma/space separated clause
	for _, sep := range []string{",", " ", ";"} {
		if i := strings.Index(spec, sep); i >= 0 {
			spec = spec[:i]
		}
	}
	spec = strings.TrimLeft(spec, "^~>=<!=vV")
	spec = strings.TrimSuffix(spec, ".*")
	if spec == "" || spec == "*" || strings.EqualFold(spec, "latest") {
		return ""
	}
	for _, r := range spec {
		if (r < '0' || r > '9') && r != '.' && r != '-' && r != '+' {
			return ""
		}
	}
	if spec[0] < '0' || spec[0] > '9' {
		return ""
	}
	return spec
}

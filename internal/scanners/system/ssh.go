package system

import (
	"context"
	"os"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanSSH(ctx context.Context) error {
	_ = ctx
	st.scanFile(homeJoin(st.home, ".ssh", "authorized_keys"), st.analyzeAuthorizedKeys)
	st.scanFile(homeJoin(st.home, ".ssh", "config"), st.analyzeSSHConfig)
	return nil
}

func (st *state) analyzeAuthorizedKeys(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)
		switch {
		case strings.Contains(lower, "command="):
			findings = append(findings, finding(
				"system/ssh-forced-command", "authorized_keys entry forces a command", model.SeverityHigh,
				path, i+1, "An SSH key is restricted to a forced command. Verify the command is expected."))
		case strings.Contains(lower, "environment="):
			findings = append(findings, finding(
				"system/ssh-environment", "authorized_keys entry injects environment variables", model.SeverityMedium,
				path, i+1, "An SSH key sets environment variables when it logs in."))
		case strings.Contains(lower, "from=\"*\"") || strings.Contains(lower, "from=\"0.0.0.0/0\""):
			findings = append(findings, finding(
				"system/ssh-any-source", "authorized_keys entry accepts any source address", model.SeverityMedium,
				path, i+1, "An SSH key is not restricted by source address."))
		}
	}
	return findings
}

func (st *state) analyzeSSHConfig(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "proxycommand") && (strings.Contains(lower, "nc ") || strings.Contains(lower, "curl") || strings.Contains(lower, "socat") || strings.Contains(lower, "bash")):
			findings = append(findings, finding(
				"system/ssh-proxy-command", "SSH ProxyCommand runs a network helper", model.SeverityHigh,
				path, i+1, "ProxyCommand executes a helper that can be abused for tunneling: "+truncate(trimmed, 140)))
		case strings.HasPrefix(lower, "localcommand"):
			findings = append(findings, finding(
				"system/ssh-local-command", "SSH LocalCommand executes a command", model.SeverityMedium,
				path, i+1, "LocalCommand runs locally after connecting: "+truncate(trimmed, 140)))
		case strings.HasPrefix(lower, "stricthostkeychecking") && strings.Contains(lower, "no"):
			findings = append(findings, finding(
				"system/ssh-host-key-disabled", "SSH host key verification disabled", model.SeverityHigh,
				path, i+1, "StrictHostKeyChecking=no allows man-in-the-middle attacks."))
		case strings.HasPrefix(lower, "userknownhostsfile") && strings.Contains(lower, "/dev/null"):
			findings = append(findings, finding(
				"system/ssh-known-hosts-disabled", "SSH known_hosts disabled", model.SeverityHigh,
				path, i+1, "UserKnownHostsFile=/dev/null discards host key verification state."))
		}
	}
	return findings
}

var _ = os.Getenv

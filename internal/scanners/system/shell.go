package system

import (
	"context"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanShell(ctx context.Context) error {
	_ = ctx
	paths := []string{
		homeJoin(st.home, ".bashrc"), homeJoin(st.home, ".bash_profile"), homeJoin(st.home, ".profile"),
		homeJoin(st.home, ".zshrc"), homeJoin(st.home, ".zprofile"), homeJoin(st.home, ".zshenv"),
		homeJoin(st.home, ".kshrc"), homeJoin(st.home, ".config", "fish", "config.fish"),
		"/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc", "/etc/zsh/zprofile",
	}
	for _, path := range paths {
		st.scanFile(path, st.analyzeShell)
	}
	return nil
}

func (st *state) analyzeShell(path string, data []byte) []model.Finding {
	var findings []model.Finding
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if reason := suspiciousLine(trimmed); reason != "" {
			findings = append(findings, finding(
				"system/shell-download-exec", "shell startup downloads or executes code", model.SeverityHigh,
				path, i+1, "Shell startup line "+reason+": "+truncate(trimmed, 140)))
		}
		switch {
		case strings.HasPrefix(lower, "bash_env=") || strings.HasPrefix(lower, "env="):
			findings = append(findings, finding(
				"system/shell-bash-env", "shell startup sets BASH_ENV", model.SeverityHigh,
				path, i+1, "BASH_ENV causes a file to be sourced by every non-interactive shell."))
		case strings.HasPrefix(lower, "ld_preload="):
			findings = append(findings, finding(
				"system/shell-ld-preload", "shell startup sets LD_PRELOAD", model.SeverityCritical,
				path, i+1, "LD_PRELOAD injects a shared library into every process started from this shell."))
		case strings.HasPrefix(lower, "prompt_command="):
			findings = append(findings, finding(
				"system/shell-prompt-command", "shell startup sets PROMPT_COMMAND", model.SeverityMedium,
				path, i+1, "PROMPT_COMMAND runs a command before every prompt."))
		case strings.HasPrefix(lower, "node_options=") && (strings.Contains(lower, "--require") || strings.Contains(lower, "--eval")):
			findings = append(findings, finding(
				"system/shell-node-options", "shell startup injects NODE_OPTIONS", model.SeverityHigh,
				path, i+1, "NODE_OPTIONS loads code into every Node.js process."))
		case strings.HasPrefix(lower, "export path=") || strings.HasPrefix(lower, "path="):
			if strings.Contains(lower, "/tmp") || strings.Contains(lower, "/dev/shm") || strings.Contains(lower, "path=.:") {
				findings = append(findings, finding(
					"system/shell-unsafe-path", "shell startup prepends an unsafe PATH entry", model.SeverityHigh,
					path, i+1, "PATH contains a temporary or current-directory entry: "+truncate(trimmed, 140)))
			}
		}
		if strings.HasPrefix(lower, "alias ") && (strings.Contains(lower, "curl") || strings.Contains(lower, "wget") || strings.Contains(lower, "base64")) {
			findings = append(findings, finding(
				"system/shell-suspicious-alias", "shell alias hides a network command", model.SeverityMedium,
				path, i+1, "Alias obscures a download or decoding command: "+truncate(trimmed, 140)))
		}
	}
	return findings
}

package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanGit(ctx context.Context) error {
	_ = ctx
	paths := []string{homeJoin(st.home, ".gitconfig"), homeJoin(st.home, ".config", "git", "config")}
	for _, path := range paths {
		st.scanFile(path, st.analyzeGitConfig)
	}
	return nil
}

func (st *state) analyzeGitConfig(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "hookspath") && strings.Contains(trimmed, "="):
			findings = append(findings, finding(
				"system/git-global-hooks", "global git hooks path is configured", model.SeverityMedium,
				path, i+1, "Git will run hooks from a non-default directory: "+truncate(trimmed, 140)))
		case strings.Contains(lower, "insteadof") && strings.Contains(lower, "http://"):
			findings = append(findings, finding(
				"system/git-insecure-rewrite", "git rewrites URLs to plaintext HTTP", model.SeverityHigh,
				path, i+1, "A git insteadOf rule downgrades remote URLs to HTTP."))
		case strings.Contains(lower, "sshcommand") && (strings.Contains(lower, "curl") || strings.Contains(lower, "nc ") || strings.Contains(lower, "bash")):
			findings = append(findings, finding(
				"system/git-ssh-command", "git SSH command runs a network helper", model.SeverityHigh,
				path, i+1, "core.sshCommand is set to a suspicious helper."))
		case strings.Contains(lower, "fsmonitor") && strings.Contains(trimmed, "="):
			findings = append(findings, finding(
				"system/git-fsmonitor", "git fsmonitor runs a command", model.SeverityMedium,
				path, i+1, "core.fsmonitor executes a program on repository operations."))
		case strings.Contains(lower, "helper") && strings.Contains(trimmed, "!"):
			findings = append(findings, finding(
				"system/git-credential-helper", "git credential helper runs a shell command", model.SeverityMedium,
				path, i+1, "A credential helper executes an inline shell command."))
		}
	}
	hooksDir := homeJoin(st.home, ".config", "git", "hooks")
	if entries, err := os.ReadDir(hooksDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			st.scanFile(filepath.Join(hooksDir, entry.Name()), nil)
		}
	}
	return findings
}

var _ = os.Getenv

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

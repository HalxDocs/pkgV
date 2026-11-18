package system

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanCron(ctx context.Context) error {
	files := []string{"/etc/crontab", "/etc/anacrontab"}
	for _, dir := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
				files = append(files, filepath.Join(dir, entry.Name()))
			}
		}
	}
	for _, path := range files {
		st.scanFile(path, st.analyzeCron)
	}
	if output, ok := userCrontab(ctx); ok {
		st.result.Stats.FilesScanned++
		st.result.Stats.BytesScanned += int64(len(output))
		findings := st.analyzeCron("user crontab", []byte(output))
		st.result.Findings = append(st.result.Findings, findings...)
	}
	return nil
}

func userCrontab(ctx context.Context) (string, bool) {
	path, err := exec.LookPath("crontab")
	if err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-l")
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	output, err := cmd.Output()
	if err != nil {
		return "", false
	}
	text := string(output)
	if strings.Contains(strings.ToLower(text), "no crontab") {
		return "", false
	}
	return text, strings.TrimSpace(text) != ""
}

func (st *state) analyzeCron(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(strings.ToUpper(trimmed), "MAILTO") || strings.HasPrefix(strings.ToUpper(trimmed), "PATH=") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "@reboot") {
			findings = append(findings, finding(
				"system/cron-reboot", "cron job runs at every boot", model.SeverityMedium,
				path, i+1, "A cron entry runs at boot: "+truncate(trimmed, 140)))
		}
		if reason := suspiciousLine(trimmed); reason != "" {
			findings = append(findings, finding(
				"system/cron-suspicious-command", "cron job downloads or executes suspicious code", model.SeverityHigh,
				path, i+1, "Cron entry "+reason+": "+truncate(trimmed, 140)))
		}
		if strings.Contains(lower, "/tmp/") || strings.Contains(lower, "/dev/shm/") {
			findings = append(findings, finding(
				"system/cron-temp-path", "cron job runs from a temporary directory", model.SeverityHigh,
				path, i+1, "Cron entry references a temporary path: "+truncate(trimmed, 140)))
		}
	}
	return findings
}

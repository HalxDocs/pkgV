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


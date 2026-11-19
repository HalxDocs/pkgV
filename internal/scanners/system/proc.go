package system

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanProcesses(ctx context.Context) error {
	_ = ctx
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	count := 0
	for _, entry := range entries {
		if count >= 50 {
			break
		}
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		if entry.Name() == strconv.Itoa(os.Getpid()) {
			continue // never flag pkgV itself (e.g. when run from /tmp)
		}
		dir := filepath.Join("/proc", entry.Name())
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil {
			continue
		}
		cmdline, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
		command := strings.ReplaceAll(string(cmdline), "\x00", " ")
		command = strings.TrimSpace(command)
		lowerExe := strings.ToLower(exe)
		switch {
		case strings.Contains(lowerExe, " (deleted)"):
			st.addProcess(entry.Name(), "system/process-deleted-binary", "process runs a deleted executable", model.SeverityHigh,
				"The executable backing PID "+entry.Name()+" was deleted after launch, a common malware technique: "+truncate(exe, 140))
			count++
		case strings.HasPrefix(lowerExe, "/tmp/") || strings.HasPrefix(lowerExe, "/dev/shm/") || strings.HasPrefix(lowerExe, "/var/tmp/"):
			st.addProcess(entry.Name(), "system/process-temp-binary", "process runs from a temporary directory", model.SeverityHigh,
				"PID "+entry.Name()+" is running "+truncate(exe, 140)+" from a temporary path.")
			count++
		}
		if reason := suspiciousLine(command); reason != "" {
			st.addProcess(entry.Name(), "system/process-suspicious-command", "process command line is suspicious", model.SeverityHigh,
				"PID "+entry.Name()+" "+reason+": "+truncate(command, 160))
			count++
		}
	}
	return nil
}

func (st *state) addProcess(pid, ruleID, title string, severity model.Severity, message string) {
	st.result.Findings = append(st.result.Findings, model.Finding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   severity,
		Category:   "system",
		Confidence: "high",
		Scanner:    "system",
		File:       "/proc/" + pid,
		Message:    message,
	})
}

package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanSystemd(ctx context.Context) error {
	_ = ctx
	dirs := []string{
		homeJoin(st.home, ".config", "systemd", "user"),
		"/etc/systemd/system",
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".service") {
				continue
			}
			st.scanFile(filepath.Join(dir, entry.Name()), st.analyzeUnit)
		}
	}
	return nil
}

func (st *state) analyzeUnit(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "execstart=") || strings.HasPrefix(lower, "execstartpre=") || strings.HasPrefix(lower, "execstoppost=") {
			command := strings.TrimSpace(trimmed[strings.Index(trimmed, "=")+1:])
			if reason := suspiciousLine(command); reason != "" {
				findings = append(findings, finding(
					"system/systemd-download-exec", "systemd unit executes suspicious code", model.SeverityHigh,
					path, i+1, "Service command "+reason+": "+truncate(command, 140)))
			}
			if strings.Contains(lower, "/tmp/") || strings.Contains(lower, "/dev/shm/") {
				findings = append(findings, finding(
					"system/systemd-temp-binary", "systemd unit runs from a temporary path", model.SeverityHigh,
					path, i+1, "Service command references a temporary path: "+truncate(command, 140)))
			}
		}
	}
	return findings
}

func (st *state) scanAutostart(ctx context.Context) error {
	_ = ctx
	dirs := []string{homeJoin(st.home, ".config", "autostart"), "/etc/xdg/autostart"}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".desktop") {
				continue
			}
			st.scanFile(filepath.Join(dir, entry.Name()), st.analyzeDesktop)
		}
	}
	return nil
}

func (st *state) analyzeDesktop(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(trimmed), "exec=") {
			continue
		}
		command := strings.TrimSpace(trimmed[strings.Index(trimmed, "=")+1:])
		if reason := suspiciousLine(command); reason != "" {
			findings = append(findings, finding(
				"system/autostart-download-exec", "desktop autostart executes suspicious code", model.SeverityHigh,
				path, i+1, "Autostart command "+reason+": "+truncate(command, 140)))
		}
		if strings.Contains(strings.ToLower(command), "/tmp/") || strings.Contains(strings.ToLower(command), "/dev/shm/") {
			findings = append(findings, finding(
				"system/autostart-temp-binary", "desktop autostart runs from a temporary path", model.SeverityHigh,
				path, i+1, "Autostart command references a temporary path: "+truncate(command, 140)))
		}
	}
	return findings
}

func (st *state) scanLaunchAgents(ctx context.Context) error {
	_ = ctx
	dirs := []string{
		homeJoin(st.home, "Library", "LaunchAgents"),
		"/Library/LaunchAgents",
		"/Library/LaunchDaemons",
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".plist") {
				continue
			}
			st.scanFile(filepath.Join(dir, entry.Name()), st.analyzePlist)
		}
	}
	return nil
}

func (st *state) analyzePlist(path string, data []byte) []model.Finding {
	lower := strings.ToLower(string(data))
	if !strings.Contains(lower, "runatload") && !strings.Contains(lower, "programarguments") {
		return nil
	}
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "<string>") {
			continue
		}
		value := strings.TrimSuffix(strings.TrimPrefix(trimmed, "<string>"), "</string>")
		if reason := suspiciousLine(value); reason != "" {
			findings = append(findings, finding(
				"system/launchd-download-exec", "launchd job executes suspicious code", model.SeverityHigh,
				path, i+1, "LaunchAgent command "+reason+": "+truncate(value, 140)))
		}
		if strings.HasPrefix(value, "/tmp/") || strings.HasPrefix(value, "/dev/shm/") {
			findings = append(findings, finding(
				"system/launchd-temp-binary", "launchd job runs from a temporary path", model.SeverityHigh,
				path, i+1, "LaunchAgent runs "+truncate(value, 140)))
		}
	}
	return findings
}

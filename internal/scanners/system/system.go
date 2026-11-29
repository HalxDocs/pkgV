// Package system audits host-level persistence, shell configuration, cron,
// services, SSH access, PATH, and running processes for compromise indicators.
package system

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/engine"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
	"github.com/HalxDocs/pkgV/internal/textutil"
)

// Scanner audits the local host configuration.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "system" }

// Description implements scanner.Scanner.
func (Scanner) Description() string {
	return "host persistence, shell startup, cron, services, SSH access, PATH, and processes"
}

type state struct {
	opts   scanner.Options
	result *scanner.Result
	eng    *engine.Engine
	home   string
}

// Scan implements scanner.Scanner.
func (s Scanner) Scan(ctx context.Context, opts scanner.Options) (scanner.Result, error) {
	result := scanner.Result{}
	st := &state{
		opts:   opts,
		result: &result,
		eng: engine.New(opts.RuleSet, engine.Options{
			Scanner:            s.Name(),
			MaxFindingsPerFile: opts.MaxFindingsPerFile,
			RedactSecrets:      opts.RedactSecrets,
			IgnoredRules:       opts.IgnoreRules,
		}),
		home: opts.Home,
	}
	if st.home == "" {
		st.home, _ = os.UserHomeDir()
	}
	checks := []func(context.Context) error{
		st.scanShell,
		st.scanSSH,
		st.scanCron,
		st.scanSystemd,
		st.scanAutostart,
		st.scanLaunchAgents,
		st.scanGit,
		st.scanEnvironment,
		st.scanPath,
		st.scanProcesses,
	}
	if opts.FullSystem {
		checks = append(checks, st.scanSetuidSystem)
	}
	for _, check := range checks {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if err := check(ctx); err != nil {
			result.AddError(s.Name(), "", err)
		}
	}
	return result, nil
}

func (st *state) scanFile(path string, content func(string, []byte) []model.Finding) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	max := st.opts.MaxFileSize
	if max <= 0 {
		max = 2 << 20
	}
	if info.Size() > max {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		st.result.AddError("system", path, err)
		return
	}
	st.result.Stats.FilesScanned++
	st.result.Stats.BytesScanned += int64(len(data))
	st.result.Findings = append(st.result.Findings, st.eng.ScanFile(display(path), data)...)
	if content != nil {
		st.result.Findings = append(st.result.Findings, content(path, data)...)
	}
}

func (st *state) add(ruleID, title string, severity model.Severity, file string, line int, message string) {
	st.result.Findings = append(st.result.Findings, model.Finding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   severity,
		Category:   "system",
		Confidence: "high",
		Scanner:    "system",
		File:       display(file),
		Line:       line,
		Message:    message,
	})
}

func finding(ruleID, title string, severity model.Severity, file string, line int, message string) model.Finding {
	return model.Finding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   severity,
		Category:   "system",
		Confidence: "high",
		Scanner:    "system",
		File:       display(file),
		Line:       line,
		Message:    message,
	}
}

func lineOf(data []byte, needle string) int {
	offset := strings.Index(string(data), needle)
	if offset < 0 {
		return 0
	}
	line, _ := textutil.NewLineIndex(data).Position(offset)
	return line
}

func display(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	cwd, err := os.Getwd()
	if err == nil {
		if rel, relErr := filepath.Rel(cwd, abs); relErr == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(abs)
}

func homeJoin(home string, parts ...string) string {
	return filepath.Join(append([]string{home}, parts...)...)
}

func exists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func truncate(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}

func suspiciousLine(line string) string {
	lower := strings.ToLower(line)
	checks := []struct {
		needle string
		reason string
	}{
		{"curl", "downloads remote content"},
		{"wget", "downloads remote content"},
		{"base64 -d", "decodes an embedded payload"},
		{"base64 --decode", "decodes an embedded payload"},
		{"/dev/tcp/", "opens a raw TCP connection"},
		{"nc -e", "spawns a reverse shell with netcat"},
		{"ncat -e", "spawns a reverse shell with ncat"},
		{"socat", "forwards a shell over a socket"},
		{"bash -c", "runs an inline shell command"},
		{"sh -c", "runs an inline shell command"},
		{"python -c", "runs inline Python"},
		{"python3 -c", "runs inline Python"},
		{"perl -e", "runs inline Perl"},
		{"powershell", "runs PowerShell"},
		{"chmod +s", "sets a setuid bit"},
		{"chmod u+s", "sets a setuid bit"},
		{"history -c", "clears shell history"},
		{"xmrig", "starts a cryptocurrency miner"},
		{"stratum+tcp", "connects to a mining pool"},
	}
	for _, check := range checks {
		if strings.Contains(lower, check.needle) {
			return check.reason
		}
	}
	return ""
}

var _ = fmt.Sprintf

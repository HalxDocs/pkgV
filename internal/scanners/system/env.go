package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanEnvironment(ctx context.Context) error {
	_ = ctx
	env := os.Environ()
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || value == "" {
			continue
		}
		lowerKey := strings.ToUpper(key)
		switch lowerKey {
		case "LD_PRELOAD":
			st.add("system/env-ld-preload", "LD_PRELOAD is set in the environment", model.SeverityCritical, "<environment>", 0,
				"LD_PRELOAD injects "+truncate(value, 120)+" into every process.")
		case "BASH_ENV", "ENV":
			st.add("system/env-bash-env", key+" is set in the environment", model.SeverityHigh, "<environment>", 0,
				key+" causes every non-interactive shell to source "+truncate(value, 120)+".")
		case "PROMPT_COMMAND":
			if suspiciousLine(value) != "" {
				st.add("system/env-prompt-command", "PROMPT_COMMAND runs suspicious code", model.SeverityHigh, "<environment>", 0,
					"PROMPT_COMMAND runs before every prompt: "+truncate(value, 140))
			}
		case "NODE_OPTIONS":
			if strings.Contains(value, "--require") || strings.Contains(value, "--eval") {
				st.add("system/env-node-options", "NODE_OPTIONS injects code", model.SeverityHigh, "<environment>", 0,
					"NODE_OPTIONS loads code into every Node.js process: "+truncate(value, 140))
			}
		case "PERL5OPT", "RUBYOPT":
			st.add("system/env-interpreter-options", key+" injects interpreter options", model.SeverityHigh, "<environment>", 0,
				key+" can load code into every interpreter process: "+truncate(value, 140))
		case "PYTHONSTARTUP":
			st.add("system/env-python-startup", "PYTHONSTARTUP is set", model.SeverityMedium, "<environment>", 0,
				"PYTHONSTARTUP executes "+truncate(value, 120)+" in interactive Python sessions.")
		case "GIT_SSH_COMMAND":
			if suspiciousLine(value) != "" {
				st.add("system/env-git-ssh", "GIT_SSH_COMMAND runs suspicious code", model.SeverityHigh, "<environment>", 0,
					"GIT_SSH_COMMAND is set to "+truncate(value, 140))
			}
		case "PYTHONPATH":
			if strings.Contains(strings.ToLower(value), "/tmp") || strings.Contains(strings.ToLower(value), "/dev/shm") {
				st.add("system/env-python-path", "PYTHONPATH includes a temporary directory", model.SeverityHigh, "<environment>", 0,
					"Python imports can be hijacked through "+truncate(value, 140))
			}
		}
	}
	return nil
}

func isTrustedSystemDir(clean string) bool {
	switch clean {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin", "/opt/homebrew/sbin":
		return true
	}
	return false
}

func (st *state) scanPath(ctx context.Context) error {
	_ = ctx
	pathValue := os.Getenv("PATH")
	for _, entry := range filepath.SplitList(pathValue) {
		if entry == "" || entry == "." || !filepath.IsAbs(entry) {
			st.add("system/path-untrusted-entry", "PATH contains an untrusted entry", model.SeverityHigh, "<environment>", 0,
				"PATH contains "+truncate(entry, 80)+", which resolves relative to the current directory.")
			continue
		}
		clean := filepath.Clean(entry)
		if clean == "/tmp" || clean == "/var/tmp" || clean == "/dev/shm" || strings.HasPrefix(clean, "/tmp/") || strings.HasPrefix(clean, "/dev/shm/") {
			st.add("system/path-temp-entry", "PATH contains a temporary directory", model.SeverityHigh, clean, 0,
				"Executables can be planted in a world-writable temporary directory on PATH.")
			continue
		}
		info, err := os.Stat(clean)
		if err != nil || !info.IsDir() {
			continue
		}
		if info.Mode().Perm()&0o002 != 0 && info.Mode()&os.ModeSticky == 0 {
			st.add("system/path-world-writable", "PATH directory is world-writable", model.SeverityHigh, clean, 0,
				"Any local user can replace executables in this directory.")
		}
		entries, err := os.ReadDir(clean)
		if err != nil {
			continue
		}
		limit := 0
		for _, item := range entries {
			if limit >= 50 {
				break
			}
			itemInfo, err := item.Info()
			if err != nil || !itemInfo.Mode().IsRegular() || itemInfo.Mode().Perm()&0o111 == 0 {
				continue
			}
			if itemInfo.Mode().Perm()&0o002 != 0 {
				st.add("system/path-world-writable-binary", "PATH executable is world-writable", model.SeverityCritical, filepath.Join(clean, item.Name()), 0,
					"A local user can replace this executable.")
				limit++
				continue
			}
			if itemInfo.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 && !isTrustedSystemDir(clean) {
				st.add("system/path-setuid-binary", "PATH executable is setuid or setgid", model.SeverityMedium, filepath.Join(clean, item.Name()), 0,
					"Setuid binaries in a user-controlled PATH entry are unusual.")
				limit++
			}
		}
	}
	return nil
}

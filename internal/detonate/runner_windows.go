//go:build windows

package detonate

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

type windowsRunner struct{ wsl string }

func (r windowsRunner) Name() string       { return "WSL2+bubblewrap" }
func (r windowsRunner) TraceEnabled() bool { return true }

func selectRunner() (runner, error) {
	p, err := exec.LookPath("wsl.exe")
	if err != nil {
		return nil, fmt.Errorf("WSL2 not found (wsl.exe missing). Install it with an elevated PowerShell: wsl --install, then re-run. Detonation on native Windows is not supported; it runs inside your WSL2 distro via bubblewrap")
	}
	return windowsRunner{wsl: p}, nil
}

func (r windowsRunner) Build(work, tmpDir, homeDir string, inner []string, allowNet bool) (string, []string, string, []string, error) {
	wWork, wTmp, wHome := winPathToWSL(work), winPathToWSL(tmpDir), winPathToWSL(homeDir)
	if wWork == "" || wTmp == "" || wHome == "" {
		return "", nil, "", nil, fmt.Errorf("detonation work path %q cannot be translated to a WSL path (UNC paths are unsupported)", work)
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "work"), 0o755); err != nil {
		return "", nil, "", nil, err
	}
	innerArgs := linuxBwrapArgs(wWork, wTmp, wHome, inner, allowNet, "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	script := "exec " + shellJoin(append([]string{"bwrap"}, innerArgs...))
	args := []string{"--cd", wWork, "--", "bash", "-lc", script}
	return r.wsl, args, work, nil, nil
}

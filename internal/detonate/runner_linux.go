//go:build linux

package detonate

import (
	"os"
	"path/filepath"
)

type linuxRunner struct{ bwrap string }

func (r linuxRunner) Name() string       { return "bubblewrap" }
func (r linuxRunner) TraceEnabled() bool { return true }
func selectRunner() (runner, error) {
	p, err := Available()
	if err != nil {
		return nil, err
	}
	return linuxRunner{bwrap: p}, nil
}

func (r linuxRunner) Build(work, tmpDir, homeDir string, inner []string, allowNet bool) (string, []string, string, []string, error) {
	// /tmp/work must exist as mountpoint inside the bound /tmp (see detonate.go Run).
	if err := os.MkdirAll(filepath.Join(tmpDir, "work"), 0o755); err != nil {
		return "", nil, "", nil, err
	}
	args := linuxBwrapArgs(work, tmpDir, homeDir, inner, allowNet, os.Getenv("PATH"))
	return r.bwrap, args, work, nil, nil
}

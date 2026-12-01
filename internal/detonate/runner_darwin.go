//go:build darwin

package detonate

import (
	"fmt"
	"os/exec"
)

type darwinRunner struct{ sandboxExec string }

func (r darwinRunner) Name() string       { return "sandbox-exec" }
func (r darwinRunner) TraceEnabled() bool { return false }

func selectRunner() (runner, error) {
	p, err := exec.LookPath("sandbox-exec")
	if err != nil {
		return nil, fmt.Errorf("sandbox-exec not found on this macOS system: %w", err)
	}
	return darwinRunner{sandboxExec: p}, nil
}

func (r darwinRunner) Build(work, tmpDir, homeDir string, inner []string, allowNet bool) (string, []string, string, []string, error) {
	profile := sandboxProfile(work, tmpDir, homeDir, allowNet)
	args := append([]string{"-p", profile, "--"}, inner...)
	env := []string{"HOME=" + homeDir, "TMPDIR=" + tmpDir}
	return r.sandboxExec, args, work, env, nil
}

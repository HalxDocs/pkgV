package detonate

import "fmt"

// runner builds the host command that executes an inner command inside
// the platform sandbox. Implementations live in build-tagged files.
type runner interface {
	Name() string
	// TraceEnabled reports whether host strace wrapping makes sense here.
	TraceEnabled() bool
	Build(work, tmpDir, homeDir string, inner []string, allowNet bool) (cmdName string, args []string, dir string, env []string, err error)
}

// RunnerAvailable reports whether a detonation runner exists on this OS
// and returns its name (bwrap / sandbox-exec / wsl+bwrap).
func RunnerAvailable() (string, error) {
	r, err := selectRunner()
	if err != nil {
		return "", err
	}
	return r.Name(), nil
}

func unsupportedRunner() (runner, error) {
	return nil, fmt.Errorf("detonation is not supported on this platform (supported: Linux via bubblewrap, macOS via sandbox-exec, Windows via WSL2+bubblewrap)")
}

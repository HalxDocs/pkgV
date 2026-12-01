//go:build !linux && !darwin && !windows

package detonate

func selectRunner() (runner, error) {
	return unsupportedRunner()
}

package npm

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func globalRoots(ctx context.Context, home string) []string {
	seen := make(map[string]struct{})
	var roots []string
	add := func(path string) {
		if path == "" {
			return
		}
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			return
		}
		seen[path] = struct{}{}
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			roots = append(roots, path)
		}
	}
	if path, err := exec.LookPath("npm"); err == nil {
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "root", "-g")
		cmd.Env = append(os.Environ(), "NO_COLOR=1", "npm_config_update_notifier=false")
		if output, err := cmd.Output(); err == nil {
			add(strings.TrimSpace(string(output)))
		}
	}
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	fallbacks := []string{
		filepath.Join(home, ".npm-global", "lib", "node_modules"),
		"/usr/local/lib/node_modules",
		"/usr/lib/node_modules",
		"/opt/homebrew/lib/node_modules",
	}
	if prefix := os.Getenv("NPM_CONFIG_PREFIX"); prefix != "" {
		fallbacks = append([]string{filepath.Join(prefix, "lib", "node_modules")}, fallbacks...)
	}
	for _, path := range fallbacks {
		add(path)
	}
	return roots
}

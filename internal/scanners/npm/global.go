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

package npm

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

func analyzeNpmrc(path string, result *scanner.Result) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return fmt.Errorf(".npmrc exceeds 1 MiB")
	}
	info, _ := os.Stat(path)
	worldReadable := info != nil && info.Mode().Perm()&0o044 != 0

	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		lowerKey := strings.ToLower(key)

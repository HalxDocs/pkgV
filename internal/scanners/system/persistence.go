package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanSystemd(ctx context.Context) error {
	_ = ctx
	dirs := []string{
		homeJoin(st.home, ".config", "systemd", "user"),
		"/etc/systemd/system",
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".service") {
				continue
			}
			st.scanFile(filepath.Join(dir, entry.Name()), st.analyzeUnit)
		}
	}
	return nil
}


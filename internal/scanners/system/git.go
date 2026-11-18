package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanGit(ctx context.Context) error {
	_ = ctx
	paths := []string{homeJoin(st.home, ".gitconfig"), homeJoin(st.home, ".config", "git", "config")}
	for _, path := range paths {
		st.scanFile(path, st.analyzeGitConfig)
	}
	return nil
}

func (st *state) analyzeGitConfig(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {

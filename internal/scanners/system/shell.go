package system

import (
	"context"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanShell(ctx context.Context) error {
	_ = ctx
	paths := []string{
		homeJoin(st.home, ".bashrc"), homeJoin(st.home, ".bash_profile"), homeJoin(st.home, ".profile"),
		homeJoin(st.home, ".zshrc"), homeJoin(st.home, ".zprofile"), homeJoin(st.home, ".zshenv"),
		homeJoin(st.home, ".kshrc"), homeJoin(st.home, ".config", "fish", "config.fish"),
		"/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc", "/etc/zsh/zprofile",
	}
	for _, path := range paths {
		st.scanFile(path, st.analyzeShell)
	}
	return nil
}


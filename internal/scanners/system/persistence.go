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

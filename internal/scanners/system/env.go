package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanEnvironment(ctx context.Context) error {
	_ = ctx
	env := os.Environ()
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || value == "" {
			continue
		}
		lowerKey := strings.ToUpper(key)
		switch lowerKey {
		case "LD_PRELOAD":
			st.add("system/env-ld-preload", "LD_PRELOAD is set in the environment", model.SeverityCritical, "<environment>", 0,

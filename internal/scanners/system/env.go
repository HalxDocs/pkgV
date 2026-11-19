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

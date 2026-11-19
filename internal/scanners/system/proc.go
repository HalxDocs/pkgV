package system

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanProcesses(ctx context.Context) error {
	_ = ctx
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}

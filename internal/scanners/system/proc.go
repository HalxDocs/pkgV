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
	count := 0
	for _, entry := range entries {
		if count >= 50 {
			break
		}
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		if entry.Name() == strconv.Itoa(os.Getpid()) {

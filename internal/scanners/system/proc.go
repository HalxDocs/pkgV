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
			continue // never flag pkgV itself (e.g. when run from /tmp)
		}
		dir := filepath.Join("/proc", entry.Name())
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil {
			continue
		}
		cmdline, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
		command := strings.ReplaceAll(string(cmdline), "\x00", " ")
		command = strings.TrimSpace(command)
		lowerExe := strings.ToLower(exe)
		switch {

package system

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

var knownSystemSetuid = map[string]struct{}{
	"sudo": {}, "su": {}, "passwd": {}, "mount": {}, "umount": {}, "ping": {}, "ping6": {},
	"ssh-agent": {}, "crontab": {}, "newgrp": {}, "chfn": {}, "chsh": {}, "gpasswd": {},
	"expiry": {}, "fusermount3": {}, "ntfs-3g": {}, "pkexec": {}, "plocate": {}, "sudo.ws": {},
	"nessus-service": {}, "vbetool": {},
}

// scanSetuidSystem sweeps the standard executable directories for setuid
// binaries outside the well-known set and world-writable executables.
// It only runs in full-system mode.
func (st *state) scanSetuidSystem(ctx context.Context) error {
	dirs := []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt"}
	count := 0
	for _, dir := range dirs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return nil
			}
			if count >= 100 {
				return fs.SkipAll
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
			mode := info.Mode()
			exec := mode.Perm()&0o111 != 0
			if !exec {
				return nil
			}
			base := entry.Name()
			lower := strings.ToLower(path)
			switch {
			case mode.Perm()&0o002 != 0:
				st.add("system/world-writable-executable", "world-writable executable in system directory", model.SeverityCritical, path, 0,
					"Executable "+base+" is writable by every local user.")
				count++
			case mode&(os.ModeSetuid|os.ModeSetgid) != 0:
				if _, known := knownSystemSetuid[base]; !known {
					st.add("system/unexpected-setuid", "unexpected setuid/setgid binary", model.SeverityMedium, path, 0,
						"Setuid/setgid binary outside the well-known system set: "+base)
					count++
				}
			}
			if strings.HasPrefix(lower, "/tmp/") || strings.HasPrefix(lower, "/dev/shm/") {
				st.add("system/temp-executable-planted", "executable planted in temporary directory", model.SeverityHigh, path, 0,
					"Executable in a temporary directory: "+base)
				count++
			}
			return nil
		})
	}
	return nil
}

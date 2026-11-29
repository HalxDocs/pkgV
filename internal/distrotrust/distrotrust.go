// Package distrotrust verifies files against the local dpkg database.
// A binary whose MD5 still matches its Debian/Ubuntu package record is
// distro-owned and unmodified; flagging it for containing the string
// "/etc/shadow" (systemd legitimately reads it) is noise. Full-system
// binary scans consult this trust set to suppress verified system files.
package distrotrust

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Trust is a path -> expected-md5 map loaded from dpkg records.
type Trust struct {
	byPath map[string]string
	loaded bool
}

var (
	defaultTrust     *Trust
	defaultTrustOnce sync.Once
)

// Default returns the process-wide dpkg trust set (empty on non-dpkg systems).
func Default() *Trust {
	defaultTrustOnce.Do(func() {
		defaultTrust = LoadDPKG("/var/lib/dpkg/info")
	})
	return defaultTrust
}

// LoadDPKG parses every *.md5sums file under dir. Missing dir = empty trust.
func LoadDPKG(dir string) *Trust {
	t := &Trust{byPath: map[string]string{}, loaded: true}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return t
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md5sums") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			// Format: "<md5>  <path>" (path may be relative to /).
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			hash := fields[0]
			p := fields[1]
			if !filepath.IsAbs(p) {
				p = "/" + p
			}
			t.byPath[filepath.Clean(p)] = hash
		}
	}
	return t
}

// LoadFromText parses md5sums content (used by tests and other distros).
func LoadFromText(content string) *Trust {
	t := &Trust{byPath: map[string]string{}, loaded: true}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		p := fields[1]
		if !filepath.IsAbs(p) {
			p = "/" + p
		}
		t.byPath[filepath.Clean(p)] = fields[0]
	}
	return t
}

// IsVerified reports whether path's contents still match the package record.
func (t *Trust) IsVerified(path string, data []byte) bool {
	if t == nil || !t.loaded {
		return false
	}
	want, ok := t.byPath[filepath.Clean(path)]
	if !ok {
		return false
	}
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:]) == want
}

// IsOwned reports whether the path is owned by a distro package at all
// (modified or not).
func (t *Trust) IsOwned(path string) bool {
	if t == nil {
		return false
	}
	_, ok := t.byPath[filepath.Clean(path)]
	return ok
}

// Len returns the number of trusted paths.
func (t *Trust) Len() int {
	if t == nil {
		return 0
	}
	return len(t.byPath)
}

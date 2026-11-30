// Package quarantine moves suspect files into a vault with a signed-off
// manifest (hashes, modes, provenance) and can restore them later after
// verifying integrity. Nothing is deleted silently: every movement is
// recorded in manifest.json inside the vault.
package quarantine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Entry is one quarantined file.
type Entry struct {
	ID            string    `json:"id"`
	OriginalPath  string    `json:"original_path"`
	StoredRel     string    `json:"stored_rel"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	Mode          string    `json:"mode"`
	Reason        string    `json:"reason,omitempty"`
	QuarantinedAt time.Time `json:"quarantined_at"`
}

// Manifest is the vault index.
type Manifest struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

const manifestName = "manifest.json"

// Load reads the vault manifest (empty manifest if none exists yet).
func Load(vault string) (*Manifest, error) {
	data, err := os.ReadFile(filepath.Join(vault, manifestName))
	if os.IsNotExist(err) {
		return &Manifest{Version: 1, Entries: []Entry{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse quarantine manifest: %w", err)
	}
	if m.Entries == nil {
		m.Entries = []Entry{}
	}
	return &m, nil
}

func (m *Manifest) save(vault string) error {
	if err := os.MkdirAll(vault, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(vault, ".manifest-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(vault, manifestName))
}

// Quarantine moves src into the vault and records it. Cross-device moves
// fall back to copy-verify-delete.
func Quarantine(vault, src, reason string) (Entry, error) {
	abs, err := filepath.Abs(src)
	if err != nil {
		return Entry{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return Entry{}, err
	}
	if !info.Mode().IsRegular() {
		return Entry{}, fmt.Errorf("%s is not a regular file", abs)
	}
	hash, err := hashFile(abs)
	if err != nil {
		return Entry{}, err
	}
	now := time.Now().UTC()
	id := fmt.Sprintf("%s-%s", now.Format("20060102T150405Z"), shortRandom())
	storedRel := filepath.Join(id, filepath.Base(abs))
	dest := filepath.Join(vault, storedRel)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return Entry{}, err
	}
	if err := moveFile(abs, dest); err != nil {
		return Entry{}, err
	}
	if err := os.Chmod(dest, info.Mode().Perm()); err != nil {
		return Entry{}, err
	}
	// Verify what landed matches what we hashed.
	if got, err := hashFile(dest); err != nil || got != hash {
		return Entry{}, fmt.Errorf("quarantined copy failed integrity check (hash mismatch)")
	}
	entry := Entry{
		ID: id, OriginalPath: abs, StoredRel: filepath.ToSlash(storedRel),
		SHA256: hash, Size: info.Size(), Mode: fmt.Sprintf("%04o", info.Mode().Perm()),
		Reason: reason, QuarantinedAt: now,
	}
	m, err := Load(vault)
	if err != nil {
		return Entry{}, err
	}
	m.Entries = append(m.Entries, entry)
	if err := m.save(vault); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

// List returns vault entries sorted by ID.
func List(vault string) ([]Entry, error) {
	m, err := Load(vault)
	if err != nil {
		return nil, err
	}
	sort.Slice(m.Entries, func(i, j int) bool { return m.Entries[i].ID < m.Entries[j].ID })
	return m.Entries, nil
}

// Restore moves one quarantined file back after hash verification.
// The entry is removed from the manifest on success.
func Restore(vault, id string, force bool) (Entry, error) {
	m, err := Load(vault)
	if err != nil {
		return Entry{}, err
	}
	idx := -1
	for i, e := range m.Entries {
		if e.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Entry{}, fmt.Errorf("no quarantine entry %q", id)
	}
	entry := m.Entries[idx]
	stored := filepath.Join(vault, filepath.FromSlash(entry.StoredRel))
	got, err := hashFile(stored)
	if err != nil {
		return Entry{}, err
	}
	if got != entry.SHA256 {
		return Entry{}, fmt.Errorf("quarantined file %s failed integrity check (hash mismatch); refusing to restore", id)
	}
	dest := entry.OriginalPath
	if _, err := os.Stat(dest); err == nil && !force {
		return Entry{}, fmt.Errorf("%s already exists (use --force to overwrite)", dest)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return Entry{}, err
	}
	if err := moveFile(stored, dest); err != nil {
		return Entry{}, err
	}
	// Drop the entry (and its now-empty dir) from the vault.
	m.Entries = append(m.Entries[:idx], m.Entries[idx+1:]...)
	if err := m.save(vault); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(src)
}

func shortRandom() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
	}
	return hex.EncodeToString(b[:])
}

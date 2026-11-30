// Package cache stores per-file findings keyed by content hash so repeat
// scans (watch mode, full-disk rescans) only re-run the rule engine on
// files whose bytes changed. Opt-in only (--cache); the on-disk store is
// a single JSON file written atomically with owner-only permissions.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/rules"
)

const maxEntries = 20000

type entry struct {
	Findings   []model.Finding   `json:"findings"`
	Components []model.Component `json:"components,omitempty"`
}

type fileStore struct {
	Version int              `json:"version"`
	Entries map[string]entry `json:"entries"`
	Order   []string         `json:"order"`
}

// Store is a concurrency-safe findings cache.
type Store struct {
	mu    sync.Mutex
	path  string
	data  fileStore
	dirty bool
}

// Load reads the store at path. Missing or corrupt files yield an empty
// store (cache is an optimization, never a correctness requirement).
func Load(path string) *Store {
	s := &Store{path: path, data: fileStore{Version: 1, Entries: map[string]entry{}}}
	raw, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	var data fileStore
	if err := json.Unmarshal(raw, &data); err != nil || data.Version != 1 {
		return s
	}
	if data.Entries == nil {
		data.Entries = map[string]entry{}
	}
	s.data = data
	return s
}

// KeyFor computes a cache key from content hash, rules hash, scanner, and
// the redaction setting (redaction changes snippets).
func KeyFor(contentHash, rulesHash, scannerName string, redact bool) string {
	material := strings.Join([]string{contentHash, rulesHash, scannerName, fmt.Sprint(redact)}, "\x00")
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

// ContentHash returns the SHA-256 hex digest of data.
func ContentHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// RulesHash fingerprints a rule set so rule changes invalidate entries.
func RulesHash(set *rules.Set) string {
	if set == nil {
		return "norules"
	}
	var parts []string
	for _, c := range set.Rules {
		r := c.Rule
		parts = append(parts, r.ID+"|"+r.Severity.String()+"|"+r.Type+"|"+r.Pattern+"|"+strings.Join(r.Patterns, ","))
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}

// Get returns cached findings/components for key.
func (s *Store) Get(key string) ([]model.Finding, []model.Component, bool) {
	if s == nil {
		return nil, nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.data.Entries[key]
	if !ok {
		return nil, nil, false
	}
	return append([]model.Finding(nil), e.Findings...), append([]model.Component(nil), e.Components...), true
}

// Put stores findings for key, evicting oldest entries past the cap.
func (s *Store) Put(key string, findings []model.Finding, comps []model.Component) {
	if s == nil || key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.data.Entries[key]; !exists {
		s.data.Order = append(s.data.Order, key)
	}
	s.data.Entries[key] = entry{
		Findings:   append([]model.Finding(nil), findings...),
		Components: append([]model.Component(nil), comps...),
	}
	s.dirty = true
	for len(s.data.Order) > maxEntries {
		oldest := s.data.Order[0]
		s.data.Order = s.data.Order[1:]
		delete(s.data.Entries, oldest)
	}
}

// Save persists the store if it changed.
func (s *Store) Save() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	if dir := filepath.Dir(s.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	data, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".cache-*")
	if err != nil {
		// Dir may be "." when path has no directory component.
		tmp, err = os.CreateTemp(".", ".cache-*")
		if err != nil {
			return err
		}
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
	return os.Rename(tmpName, s.path)
}

// Len returns the number of cached entries.
func (s *Store) Len() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.data.Entries)
}

// Package rules loads and indexes pkgV's built-in and user rule sets.
package rules

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/HalxDocs/pkgV/internal/rule"
	"gopkg.in/yaml.v3"
)

const maxRuleFileSize = 2 << 20 // 2 MiB

// Set is an indexed collection of compiled rules.
type Set struct {
	Rules []*rule.Compiled
	ByID  map[string]*rule.Compiled
}

// NewSet creates an empty rule set.
func NewSet() *Set {
	return &Set{ByID: make(map[string]*rule.Compiled)}
}

// Len returns the number of rules.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.Rules)
}

// Add compiles and adds a rule. When override is false, duplicate IDs fail.
func (s *Set) Add(r *rule.Rule, override bool) error {
	compiled, err := rule.Compile(r)
	if err != nil {
		return err
	}
	if existing, ok := s.ByID[r.ID]; ok && !override {
		return fmt.Errorf("duplicate rule id %q (%s and %s)", r.ID, existing.Rule.Source, r.Source)
	}
	if s.ByID == nil {
		s.ByID = make(map[string]*rule.Compiled)
	}
	_, exists := s.ByID[r.ID]
	s.ByID[r.ID] = compiled
	if exists {
		for i, existing := range s.Rules {
			if existing.Rule.ID == r.ID {
				s.Rules[i] = compiled
				break
			}
		}
	} else {
		s.Rules = append(s.Rules, compiled)
	}
	return nil
}

// Merge adds every rule from other, overriding identical IDs.
func (s *Set) Merge(other *Set) error {
	if other == nil {
		return nil
	}
	for _, compiled := range other.Rules {
		if err := s.Add(compiled.Rule, true); err != nil {
			return err
		}
	}
	s.sort()
	return nil
}

func (s *Set) sort() {
	s.Rules = s.Rules[:0]
	for _, compiled := range s.ByID {
		s.Rules = append(s.Rules, compiled)
	}
	sort.Slice(s.Rules, func(i, j int) bool { return s.Rules[i].Rule.ID < s.Rules[j].Rule.ID })
}

// Get returns a rule by ID.
func (s *Set) Get(id string) (*rule.Compiled, bool) {
	if s == nil {
		return nil, false
	}
	compiled, ok := s.ByID[id]
	return compiled, ok
}

// Categories returns sorted unique categories.
func (s *Set) Categories() []string {
	seen := make(map[string]struct{})
	for _, compiled := range s.Rules {
		seen[compiled.Rule.Category] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for category := range seen {
		out = append(out, category)
	}
	sort.Strings(out)
	return out
}

// LoadBuiltin loads the embedded rule corpus.
func LoadBuiltin() (*Set, error) {
	return LoadFS(builtinFS, builtinRoot)
}

// LoadFS loads every YAML rule under root in fsys.
func LoadFS(fsys fs.FS, root string) (*Set, error) {
	set := NewSet()
	var files []string
	err := fs.WalkDir(fsys, root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !isRuleFile(path) {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk rules: %w", err)
	}
	sort.Strings(files)
	for _, path := range files {
		loaded, err := LoadFileFS(fsys, path)
		if err != nil {
			return nil, err
		}
		for _, r := range loaded {
			r.Source = path
			if err := set.Add(r, false); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	set.sort()
	return set, nil
}

// LoadFileFS loads all rule documents from one file.
func LoadFileFS(fsys fs.FS, path string) ([]*rule.Rule, error) {
	file, err := fsys.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open rule %s: %w", path, err)
	}
	defer file.Close()
	return decodeRules(io.LimitReader(file, maxRuleFileSize), path)
}

// LoadPaths loads rules from explicit files and directories.
func LoadPaths(paths []string) (*Set, error) {
	set := NewSet()
	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			return nil, fmt.Errorf("rule path %s: %w", root, err)
		}
		if !info.IsDir() {
			loaded, err := loadFile(root)
			if err != nil {
				return nil, err
			}
			for _, r := range loaded {
				if err := set.Add(r, false); err != nil {
					return nil, fmt.Errorf("%s: %w", root, err)
				}
			}
			continue
		}
		err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !isRuleFile(path) {
				return nil
			}
			loaded, err := loadFile(path)
			if err != nil {
				return err
			}
			for _, r := range loaded {
				if err := set.Add(r, false); err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk rules %s: %w", root, err)
		}
	}
	set.sort()
	return set, nil
}

func loadFile(path string) ([]*rule.Rule, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open rule %s: %w", path, err)
	}
	defer file.Close()
	rules, err := decodeRules(io.LimitReader(file, maxRuleFileSize), path)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		r.Source = path
	}
	return rules, nil
}

func decodeRules(reader io.Reader, path string) ([]*rule.Rule, error) {
	decoder := yaml.NewDecoder(reader)
	var out []*rule.Rule
	for {
		var r rule.Rule
		err := decoder.Decode(&r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: parse yaml: %w", path, err)
		}
		if r.ID == "" && r.Title == "" {
			continue
		}
		r.Source = path
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, &r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no rules found", path)
	}
	return out, nil
}

func isRuleFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

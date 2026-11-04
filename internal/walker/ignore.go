package walker

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/HalxDocs/pkgV/internal/glob"
)

// ignorePattern is one gitignore-style rule.
type ignorePattern struct {
	glob     string
	negate   bool
	dirOnly  bool
	anchored bool
	base     string // root-relative directory that owns the rule
}

// Matcher evaluates .gitignore and .pkgvignore rules lazily.
type Matcher struct {
	root       string
	respectGit bool
	extra      []ignorePattern
	cache      map[string][]ignorePattern
	mu         sync.Mutex
}

// NewMatcher creates a path matcher rooted at root.
func NewMatcher(root string, extra []string, respectGit bool) *Matcher {
	m := &Matcher{
		root:       root,
		respectGit: respectGit,
		cache:      make(map[string][]ignorePattern),
	}
	for _, pattern := range extra {
		if compiled, ok := compileIgnore(pattern, ""); ok {
			m.extra = append(m.extra, compiled)
		}
	}
	return m
}

// Ignored reports whether the root-relative path should be skipped.
func (m *Matcher) Ignored(rel string, isDir bool) bool {
	rel = strings.TrimPrefix(glob.Normalize(rel), "./")
	if rel == "." || rel == "" {
		return false
	}
	m.mu.Lock()
	patterns := m.collect(rel)
	m.mu.Unlock()

	ignored := false
	for _, pattern := range patterns {
		if pattern.matches(rel, isDir) {
			ignored = !pattern.negate
		}
	}
	return ignored
}

func (m *Matcher) collect(rel string) []ignorePattern {
	var out []ignorePattern
	out = append(out, m.load(m.root)...)
	dir := m.root
	parts := strings.Split(rel, "/")
	for i := 0; i < len(parts)-1; i++ {
		dir = filepath.Join(dir, parts[i])
		out = append(out, m.load(dir)...)
	}
	out = append(out, m.extra...)
	return out
}

func (m *Matcher) load(dir string) []ignorePattern {
	if cached, ok := m.cache[dir]; ok {
		return cached
	}
	var patterns []ignorePattern
	relBase := ""
	if rel, err := filepath.Rel(m.root, dir); err == nil && rel != "." {
		relBase = filepath.ToSlash(rel)
	}
	names := []string{".pkgvignore"}
	if m.respectGit {
		names = append(names, ".gitignore")
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil || info.IsDir() || info.Size() > 256<<10 {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 0, 64<<10), 256<<10)
		for scanner.Scan() {
			if compiled, ok := compileIgnore(scanner.Text(), relBase); ok {
				patterns = append(patterns, compiled)
			}
		}
		file.Close()
	}
	m.cache[dir] = patterns
	return patterns
}

func compileIgnore(line, base string) (ignorePattern, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ignorePattern{}, false
	}
	pattern := ignorePattern{base: base}
	if strings.HasPrefix(line, "!") {
		pattern.negate = true
		line = strings.TrimSpace(line[1:])
	}
	if strings.HasPrefix(line, `\#`) {
		line = line[1:]
	}
	if line == "" {
		return ignorePattern{}, false
	}
	if strings.HasSuffix(line, "/") {
		pattern.dirOnly = true
		line = strings.TrimSuffix(line, "/")
	}
	if strings.HasPrefix(line, "/") {
		pattern.anchored = true
		line = strings.TrimPrefix(line, "/")
	}
	if strings.Contains(line, "/") {
		pattern.anchored = true
	}
	if line == "" {
		return ignorePattern{}, false
	}
	pattern.glob = line
	return pattern, true
}

func (p ignorePattern) matches(rel string, isDir bool) bool {
	local := rel
	if p.base != "" {
		if !strings.HasPrefix(rel, p.base+"/") {
			return false
		}
		local = strings.TrimPrefix(rel, p.base+"/")
	}
	if local == "" {
		return false
	}
	// A pattern that matches a directory ignores everything below it, so test
	// the path and every ancestor prefix.
	parts := strings.Split(local, "/")
	for i := 1; i <= len(parts); i++ {
		candidate := strings.Join(parts[:i], "/")
		candidateIsDir := i < len(parts) || isDir
		if p.dirOnly && !candidateIsDir {
			continue
		}
		if p.matchesOne(candidate) {
			return true
		}
	}
	return false
}

func (p ignorePattern) matchesOne(candidate string) bool {
	if p.anchored {
		ok, err := glob.Match(p.glob, candidate)
		return err == nil && ok
	}
	base := candidate
	if i := strings.LastIndex(candidate, "/"); i >= 0 {
		base = candidate[i+1:]
	}
	ok, err := glob.Match(p.glob, base)
	return err == nil && ok
}

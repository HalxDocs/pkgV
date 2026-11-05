// Package walker provides a safe, ignore-aware filesystem traversal.
package walker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// DefaultDirs are never traversed by the repository scanner. They are build
// output, caches, or vendored dependency trees rather than first-party code.
var DefaultDirs = map[string]struct{}{
	".git": {}, ".hg": {}, ".svn": {},
	"node_modules": {}, "bower_components": {}, "jspm_packages": {},
	"vendor": {}, "third_party": {},
	".venv": {}, "venv": {}, "env": {}, "__pycache__": {},
	".tox": {}, ".nox": {}, ".mypy_cache": {}, ".pytest_cache": {}, ".ruff_cache": {},
	".next": {}, ".nuxt": {}, ".svelte-kit": {}, ".astro": {},
	".cache": {}, ".parcel-cache": {}, ".turbo": {}, ".nx": {},
	"dist": {}, "build": {}, "out": {}, "target": {}, "coverage": {},
	".idea": {}, ".vscode-test": {}, ".terraform": {},
	"Pods": {}, "DerivedData": {}, ".gradle": {}, ".m2": {},
}

// Options controls traversal.
type Options struct {
	Root             string
	IncludeHidden    bool
	RespectGitignore bool
	FollowSymlinks   bool
	Exclude          []string
	IgnorePaths      []string
	MaxFileSize      int64
}

// File describes a regular file selected for scanning.
type File struct {
	Path string // absolute or root-joined path
	Rel  string // slash-separated path relative to root
	Size int64
	Mode fs.FileMode
}

// Stats summarizes a traversal.
type Stats struct {
	Visited int
	Skipped int
	Errors  int
}

// Walk calls visit for every regular file under opts.Root.
func Walk(ctx context.Context, opts Options, visit func(File) error) (Stats, error) {
	var stats Stats
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return stats, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return stats, err
	}
	if !info.IsDir() {
		return stats, fmt.Errorf("%s is not a directory", opts.Root)
	}
	matcher := NewMatcher(root, append(append([]string(nil), opts.Exclude...), opts.IgnorePaths...), opts.RespectGitignore)

	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if walkErr != nil {
			stats.Errors++
			if errors.Is(walkErr, fs.ErrPermission) {
				return nil
			}
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			stats.Errors++
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		base := entry.Name()
		if entry.IsDir() {
			if _, skip := DefaultDirs[base]; skip {
				stats.Skipped++
				return fs.SkipDir
			}
			if !opts.IncludeHidden && strings.HasPrefix(base, ".") {
				stats.Skipped++
				return fs.SkipDir
			}
			if matcher.Ignored(rel, true) {
				stats.Skipped++
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			if !opts.FollowSymlinks {
				stats.Skipped++
				return nil
			}
			target, statErr := os.Stat(path)
			if statErr != nil || !target.Mode().IsRegular() {
				stats.Skipped++
				return nil
			}
		} else if !entry.Type().IsRegular() {
			stats.Skipped++
			return nil
		}
		if base == ".DS_Store" {
			stats.Skipped++
			return nil
		}
		if !opts.IncludeHidden && strings.HasPrefix(base, ".") {
			stats.Skipped++
			return nil
		}
		if matcher.Ignored(rel, false) {
			stats.Skipped++
			return nil
		}
		info, statErr := entry.Info()
		if statErr != nil {
			stats.Errors++
			return nil
		}
		if opts.MaxFileSize > 0 && info.Size() > opts.MaxFileSize {
			stats.Skipped++
			return nil
		}
		stats.Visited++
		return visit(File{Path: path, Rel: rel, Size: info.Size(), Mode: info.Mode()})
	})
	if err != nil {
		return stats, err
	}
	return stats, nil
}

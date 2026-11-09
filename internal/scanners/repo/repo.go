// Package repo scans source trees with the declarative rule engine.
package repo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/HalxDocs/pkgV/internal/engine"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
	"github.com/HalxDocs/pkgV/internal/walker"
)

// Scanner walks repositories and evaluates content rules.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "repo" }

// Description implements scanner.Scanner.
func (Scanner) Description() string { return "source trees, secrets, scripts, and suspicious code" }

// Scan implements scanner.Scanner.
func (s Scanner) Scan(ctx context.Context, opts scanner.Options) (scanner.Result, error) {
	result := scanner.Result{}
	eng := engine.New(opts.RuleSet, engine.Options{
		Scanner:            s.Name(),
		MaxFindingsPerFile: opts.MaxFindingsPerFile,
		RedactSecrets:      opts.RedactSecrets,
		IgnoredRules:       opts.IgnoreRules,
	})
	if eng.RuleCount() == 0 {
		return result, errors.New("no rules loaded")
	}
	jobs := opts.Jobs
	if jobs <= 0 {
		jobs = runtime.NumCPU()
	}
	if jobs > 32 {
		jobs = 32
	}

	for _, root := range opts.Roots {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		info, err := os.Stat(root)
		if err != nil {
			result.AddError(s.Name(), root, err)
			continue
		}
		if info.IsDir() {
			if err := walkRoot(ctx, root, eng, opts, jobs, &result); err != nil {
				if errors.Is(err, context.Canceled) {
					return result, err
				}
				result.AddError(s.Name(), root, err)
			}
			continue
		}
		if info.Mode().IsRegular() {
			scanFile(ctx, root, info.Size(), eng, opts, &result)
		}
	}
	return result, nil
}

func walkRoot(ctx context.Context, root string, eng *engine.Engine, opts scanner.Options, jobs int, result *scanner.Result) error {
	type workItem struct {
		path    string
		display string
		rel     string
		size    int64
	}
	type outcome struct {
		findings []model.Finding
		bytes    int64
		err      error
		path     string
	}

	work := make(chan workItem, jobs*2)
	outcomes := make(chan outcome, jobs*2)
	var workers sync.WaitGroup
	for i := 0; i < jobs; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for item := range work {
				if ctx.Err() != nil {
					return
				}
				data, err := readLimited(item.path, opts.MaxFileSize)
				if err != nil {
					outcomes <- outcome{path: item.path, err: err}
					continue
				}
				findings := eng.ScanFile(item.display, data)
				outcomes <- outcome{findings: findings, bytes: int64(len(data)), path: item.path}
			}
		}()
	}

	walkStats := make(chan walker.Stats, 1)
	walkErr := make(chan error, 1)
	go func() {
		defer close(work)
		stats, err := walker.Walk(ctx, walker.Options{
			Root:             root,
			IncludeHidden:    opts.IncludeHidden,
			RespectGitignore: opts.RespectGitignore,
			MaxFileSize:      opts.MaxFileSize,
			Exclude:          opts.Exclude,
			IgnorePaths:      opts.IgnorePaths,
		}, func(file walker.File) error {
			display := displayPath(file.Path)
			select {
			case work <- workItem{path: file.Path, display: display, rel: file.Rel, size: file.Size}:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		walkStats <- stats
		walkErr <- err
	}()

	collected := make(chan []outcome, 1)
	go func() {
		var all []outcome
		for item := range outcomes {
			all = append(all, item)
		}
		collected <- all
	}()

	workers.Wait()
	close(outcomes)
	all := <-collected
	stats := <-walkStats
	err := <-walkErr

	for _, item := range all {
		if item.err != nil {
			result.AddError("repo", item.path, item.err)
			continue
		}
		result.Findings = append(result.Findings, item.findings...)
		result.Stats.BytesScanned += item.bytes
	}
	result.Stats.FilesScanned += stats.Visited
	result.Stats.FilesSkipped += stats.Skipped
	if err != nil {
		return err
	}
	if stats.Errors > 0 {
		result.Errors = append(result.Errors, model.ScanError{
			Scanner: "repo",
			Path:    root,
			Message: fmt.Sprintf("%d paths could not be read", stats.Errors),
		})
	}
	return nil
}

func scanFile(ctx context.Context, path string, size int64, eng *engine.Engine, opts scanner.Options, result *scanner.Result) {
	_ = ctx
	data, err := readLimited(path, opts.MaxFileSize)
	if err != nil {
		result.AddError("repo", path, err)
		return
	}
	_ = size
	result.Findings = append(result.Findings, eng.ScanFile(displayPath(path), data)...)
	result.Stats.FilesScanned++
	result.Stats.BytesScanned += int64(len(data))
}

func readLimited(path string, max int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if max <= 0 {
		return io.ReadAll(file)
	}
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("file exceeds %d bytes", max)
	}
	return data, nil
}

func displayPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	cwd, err := os.Getwd()
	if err == nil {
		if rel, relErr := filepath.Rel(cwd, abs); relErr == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(abs)
}

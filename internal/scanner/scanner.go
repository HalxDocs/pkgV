// Package scanner defines the contract implemented by pkgV scanners.
package scanner

import (
	"context"

	"github.com/HalxDocs/pkgV/internal/cache"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/rules"
)

// Names lists the scanners that ship with pkgV.
var Names = []string{"repo", "npm", "deps", "tools", "system", "history"}

// Descriptions maps scanner names to one-line summaries.
var Descriptions = map[string]string{
	"repo":    "source trees in every language, binaries, and archives",
	"npm":     "npm manifests, lifecycle scripts, lockfiles, config, and global packages",
	"deps":    "Python, Go, Rust, Ruby, PHP, Java, .NET, Swift, Dart, Elixir and other package ecosystems",
	"tools":   "MCP servers, AI coding tool settings, editor tasks, and prompt injection",
	"system":  "host persistence, shell startup, cron, services, SSH access, PATH, and processes",
	"history": "every blob ever committed to a git repository, even if later deleted",
}

// Options is the shared configuration handed to every scanner.
type Options struct {
	Roots              []string
	Exclude            []string
	IgnorePaths        []string
	IgnoreRules        []string
	Jobs               int
	MaxFileSize        int64
	MaxFindingsPerFile int
	IncludeHidden      bool
	RespectGitignore   bool
	RedactSecrets      bool
	RuleSet            *rules.Set
	Home               string
	NpmGlobal          bool
	Verbose            bool
	Debug              bool
	IncludeBinaries    bool
	ScanArchives       bool
	FullSystem         bool
	MaxFiles           int
	Cache              *cache.Store
	CacheRulesHash     string
	Deep               bool
}

// Result is the output of one scanner run.
type Result struct {
	Findings   []model.Finding
	Components []model.Component
	Stats      model.Stats
	Errors     []model.ScanError
}

// Scanner is implemented by every detection module.
type Scanner interface {
	Name() string
	Description() string
	Scan(ctx context.Context, opts Options) (Result, error)
}

// AddError appends a non-fatal scanning error.
func (r *Result) AddError(scanner, path string, err error) {
	if err == nil {
		return
	}
	r.Errors = append(r.Errors, model.ScanError{Scanner: scanner, Path: path, Message: err.Error()})
}

// Package scanner defines the contract implemented by pkgV scanners.
package scanner

import (
	"context"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/rules"
)

// Names lists the scanners that ship with pkgV.
var Names = []string{"repo", "npm", "tools", "system"}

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
}

// Result is the output of one scanner run.
type Result struct {
	Findings []model.Finding
	Stats    model.Stats
	Errors   []model.ScanError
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

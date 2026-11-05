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

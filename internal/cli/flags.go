package cli

import (
	"fmt"
	"strings"

	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/spf13/cobra"
)

type scanFlags struct {
	format         string
	severity       string
	failOn         string
	scanners       []string
	all            bool
	system         bool
	exclude        []string
	ignorePath     []string
	ignoreRule     []string
	rulePaths      []string
	baseline       string
	jobs           int
	maxFileSize    string
	maxFindings    int
	includeHidden  bool
	excludeHidden  bool
	noGitignore    bool
	showSecrets    bool
	redactSecrets  bool
	npmGlobal      bool
	noNpmGlobal    bool
	output         string
	noSummary      bool
	noFail         bool
	noBuiltinRules bool
	listScanners   bool
}

func bindScanFlags(cmd *cobra.Command, f *scanFlags) *scanFlags {
	if f == nil {
		f = &scanFlags{}
	}
	flags := cmd.Flags()
	flags.StringVarP(&f.format, "format", "f", "", "output format: table, json, jsonl, sarif, markdown, csv")

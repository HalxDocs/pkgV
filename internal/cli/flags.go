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
	flags.StringVarP(&f.severity, "severity", "s", "", "minimum severity to report: info, low, medium, high, critical")
	flags.StringVar(&f.failOn, "fail-on", "", "exit 1 at or above this severity: low, medium, high, critical")
	flags.StringSliceVar(&f.scanners, "scanners", nil, "scanners to run (comma-separated): repo,npm,tools,system")
	flags.BoolVar(&f.all, "all", false, "run every scanner, including system")
	flags.BoolVar(&f.system, "system", false, "add the host system scanner")
	flags.StringSliceVar(&f.exclude, "exclude", nil, "additional glob patterns to skip")
	flags.StringSliceVar(&f.ignorePath, "ignore-path", nil, "glob patterns whose findings are suppressed")
	flags.StringSliceVar(&f.ignoreRule, "ignore-rule", nil, "rule IDs to suppress")
	flags.StringSliceVar(&f.rulePaths, "rules", nil, "additional rule files or directories")
	flags.StringVar(&f.baseline, "baseline", "", "baseline file of accepted fingerprints")
	flags.IntVarP(&f.jobs, "jobs", "j", 0, "parallel file workers (0 = CPU count)")
	flags.StringVar(&f.maxFileSize, "max-file-size", "", "maximum file size to scan (for example 2MiB)")
	flags.IntVar(&f.maxFindings, "max-findings-per-file", 0, "maximum findings per file")
	flags.BoolVar(&f.includeHidden, "include-hidden", false, "scan hidden files and directories")
	flags.BoolVar(&f.excludeHidden, "exclude-hidden", false, "skip hidden files and directories")
	flags.BoolVar(&f.noGitignore, "no-gitignore", false, "do not honor .gitignore")
	flags.BoolVar(&f.showSecrets, "show-secrets", false, "print secret values instead of redacting them")
	flags.BoolVar(&f.redactSecrets, "redact-secrets", false, "redact secret values (default)")

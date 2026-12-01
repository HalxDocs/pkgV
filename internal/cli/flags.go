package cli

import (
	"fmt"
	"strings"

	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/spf13/cobra"
)

type scanFlags struct {
	format          string
	severity        string
	failOn          string
	scanners        []string
	all             bool
	system          bool
	exclude         []string
	ignorePath      []string
	ignoreRule      []string
	rulePaths       []string
	baseline        string
	jobs            int
	maxFileSize     string
	maxFindings     int
	includeHidden   bool
	excludeHidden   bool
	noGitignore     bool
	showSecrets     bool
	redactSecrets   bool
	npmGlobal       bool
	noNpmGlobal     bool
	output          string
	noSummary       bool
	noFail          bool
	noBuiltinRules  bool
	listScanners    bool
	fullSystem      bool
	includeBinaries bool
	noBinaries      bool
	scanArchives    bool
	noArchives      bool
	checkOSV        bool
	useCache        bool
	deep            bool
}

func bindScanFlags(cmd *cobra.Command, f *scanFlags) *scanFlags {
	if f == nil {
		f = &scanFlags{}
	}
	flags := cmd.Flags()
	flags.StringVarP(&f.format, "format", "f", "", "output format: table, json, jsonl, sarif, markdown, csv")
	flags.StringVarP(&f.severity, "severity", "s", "", "minimum severity to report: info, low, medium, high, critical")
	flags.StringVar(&f.failOn, "fail-on", "", "exit 1 at or above this severity: low, medium, high, critical")
	flags.StringSliceVar(&f.scanners, "scanners", nil, "scanners to run (comma-separated): repo,npm,deps,tools,system,history")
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
	flags.BoolVar(&f.npmGlobal, "npm-global", false, "include globally installed npm packages")
	flags.BoolVar(&f.noNpmGlobal, "no-npm-global", false, "skip globally installed npm packages")
	flags.StringVarP(&f.output, "output", "o", "", "write the report to a file instead of stdout")
	flags.BoolVar(&f.noSummary, "no-summary", false, "omit the table summary")
	flags.BoolVar(&f.noFail, "no-fail", false, "always exit 0 when the scan completes")
	flags.BoolVar(&f.noBuiltinRules, "no-builtin-rules", false, "use only rules supplied with --rules")
	flags.BoolVar(&f.listScanners, "list-scanners", false, "list available scanners and exit")
	flags.BoolVar(&f.fullSystem, "full-system", false, "scan the entire computer: root /, all scanners, binaries and archives")
	flags.BoolVar(&f.fullSystem, "entire-computer", false, "alias for --full-system")
	flags.BoolVar(&f.includeBinaries, "include-binaries", false, "scan compiled binaries (strings, entropy, known-bad indicators)")
	flags.BoolVar(&f.noBinaries, "no-binaries", false, "skip binary files")
	flags.BoolVar(&f.scanArchives, "scan-archives", false, "inspect archives (zip/tar/jar/wheel/...) in memory")
	flags.BoolVar(&f.noArchives, "no-archives", false, "skip archive files")
	flags.BoolVar(&f.checkOSV, "check-osv", false, "query osv.dev for known vulnerabilities in discovered dependencies (sends names+versions)")
	flags.BoolVar(&f.useCache, "cache", false, "cache per-file findings by content hash (speeds rescans and watch mode)")
	flags.BoolVar(&f.deep, "deep", false, "deep-research pass: statistical anomalies, homoglyphs, hidden Unicode, covert channels")
	return f
}

func (a *app) resolveScanConfig(cmd *cobra.Command, f *scanFlags) (config.Config, error) {
	cfg, _, err := a.loadConfig()
	if err != nil {
		return cfg, err
	}
	flags := cmd.Flags()
	if flags.Changed("format") {
		cfg.Format = strings.ToLower(f.format)
	}
	if flags.Changed("severity") {
		severity, err := model.ParseSeverity(f.severity)
		if err != nil {
			return cfg, err
		}
		cfg.Severity = severity
	}
	if flags.Changed("fail-on") {
		severity, err := model.ParseSeverity(f.failOn)
		if err != nil {
			return cfg, err
		}
		cfg.FailOn = severity
	}
	if flags.Changed("scanners") {
		cfg.Scanners = config.NormalizeScanners(f.scanners)
	}
	if f.all {
		cfg.Scanners = config.NormalizeScanners([]string{"all"})
	}
	if f.system {
		cfg.Scanners = config.NormalizeScanners(append(cfg.Scanners, "system"))
	}
	if len(f.exclude) > 0 {
		cfg.Exclude = append(cfg.Exclude, f.exclude...)
	}
	if len(f.ignorePath) > 0 {
		cfg.IgnorePaths = append(cfg.IgnorePaths, f.ignorePath...)
	}
	if len(f.ignoreRule) > 0 {
		cfg.IgnoreRules = append(cfg.IgnoreRules, f.ignoreRule...)
	}
	if len(f.rulePaths) > 0 {
		cfg.Rules = append(cfg.Rules, f.rulePaths...)
	}
	if flags.Changed("baseline") {
		cfg.Baseline = f.baseline
	}
	if flags.Changed("jobs") {
		cfg.Jobs = f.jobs
	}
	if flags.Changed("max-file-size") {
		size, err := config.ParseByteSize(f.maxFileSize)
		if err != nil {
			return cfg, err
		}
		cfg.MaxFileSize = config.ByteSize(size)
	}
	if flags.Changed("max-findings-per-file") {
		cfg.MaxFindingsPerFile = f.maxFindings
	}
	if f.includeHidden && f.excludeHidden {
		return cfg, fmt.Errorf("--include-hidden and --exclude-hidden cannot be used together")
	}
	if f.includeHidden {
		cfg.IncludeHidden = true
	}
	if f.excludeHidden {
		cfg.IncludeHidden = false
	}
	if f.noGitignore {
		cfg.RespectGitignore = false
	}
	if f.showSecrets && f.redactSecrets {
		return cfg, fmt.Errorf("--show-secrets and --redact-secrets cannot be used together")
	}
	if f.showSecrets {
		cfg.RedactSecrets = false
	}
	if f.redactSecrets {
		cfg.RedactSecrets = true
	}
	if f.npmGlobal && f.noNpmGlobal {
		return cfg, fmt.Errorf("--npm-global and --no-npm-global cannot be used together")
	}
	if f.npmGlobal {
		cfg.NpmGlobal = true
	}
	if f.noNpmGlobal {
		cfg.NpmGlobal = false
	}
	if f.includeBinaries && f.noBinaries {
		return cfg, fmt.Errorf("--include-binaries and --no-binaries cannot be used together")
	}
	if f.includeBinaries {
		cfg.IncludeBinaries = true
	}
	if f.noBinaries {
		cfg.IncludeBinaries = false
	}
	if f.scanArchives && f.noArchives {
		return cfg, fmt.Errorf("--scan-archives and --no-archives cannot be used together")
	}
	if f.scanArchives {
		cfg.ScanArchives = true
	}
	if f.noArchives {
		cfg.ScanArchives = false
	}
	if flags.Changed("check-osv") {
		cfg.CheckOSV = f.checkOSV
	}
	if f.checkOSV {
		cfg.CheckOSV = true
	}
	if flags.Changed("cache") {
		cfg.UseCache = f.useCache
	}
	if flags.Changed("deep") {
		cfg.DeepScan = f.deep
	}
	if f.fullSystem {
		cfg.FullSystem = true
		cfg.Scanners = config.NormalizeScanners([]string{"all"})
		cfg.IncludeBinaries = true
		cfg.ScanArchives = true
		cfg.RespectGitignore = false
		cfg.IncludeHidden = true
	}
	cfg.Scanners = config.NormalizeScanners(cfg.Scanners)
	if err := validateScanners(cfg.Scanners); err != nil {
		return cfg, err
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func validateScanners(values []string) error {
	known := map[string]struct{}{"repo": {}, "npm": {}, "deps": {}, "tools": {}, "system": {}, "history": {}}
	for _, value := range values {
		if _, ok := known[value]; !ok {
			return fmt.Errorf("unknown scanner %q", value)
		}
	}
	return nil
}

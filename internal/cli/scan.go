package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/HalxDocs/pkgV/internal/baseline"
	"github.com/HalxDocs/pkgV/internal/cache"
	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/osvquery"
	"github.com/HalxDocs/pkgV/internal/output"
	"github.com/HalxDocs/pkgV/internal/report"
	"github.com/HalxDocs/pkgV/internal/rules"
	"github.com/HalxDocs/pkgV/internal/scanner"
	"github.com/HalxDocs/pkgV/internal/scanners/deps"
	"github.com/HalxDocs/pkgV/internal/scanners/history"
	"github.com/HalxDocs/pkgV/internal/scanners/npm"
	"github.com/HalxDocs/pkgV/internal/scanners/repo"
	"github.com/HalxDocs/pkgV/internal/scanners/system"
	"github.com/HalxDocs/pkgV/internal/scanners/tools"
	"github.com/HalxDocs/pkgV/internal/version"
	"github.com/spf13/cobra"
)

func newScanCommand(a *app) *cobra.Command {
	flags := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "scan [path...]",
		Short: "Scan repositories and the local host for suspicious content",
		Long:  "Scan source trees, npm projects, AI tool configuration, and optional host-level persistence for malicious or suspicious indicators. The scan is read-only and never executes project code.",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if flags.listScanners {
				for _, name := range scanner.Names {
					fmt.Fprintln(cmd.OutOrStdout(), name)
				}
				return nil
			}
			cfg, err := a.resolveScanConfig(cmd, flags)
			if err != nil {
				return err
			}
			roots := args
			if cfg.FullSystem {
				roots = []string{fullSystemRoot()}
				if !cfg.Quiet {
					fmt.Fprintf(cmd.ErrOrStderr(), "pkgv: full-system scan of %s — this can take a long time on a large disk; Ctrl+C stops it\n", roots[0])
				}
			}
			if len(roots) == 0 {
				roots = []string{"."}
			}
			for i, root := range roots {
				roots[i] = config.ExpandHome(root)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			rep, err := executeScan(ctx, a, cfg, roots, flags)
			if err != nil {
				return err
			}
			if err := writeReport(cmd, a, cfg, rep, flags); err != nil {
				return err
			}
			if !flags.noFail {
				for _, finding := range rep.Findings {
					if finding.Severity >= cfg.FailOn {
						return &ExitError{Code: 1, Err: ErrFindings}
					}
				}
			}
			return nil
		},
	}
	bindScanFlags(cmd, flags)
	return cmd
}

func executeScan(ctx context.Context, a *app, cfg config.Config, roots []string, flags *scanFlags) (*model.Report, error) {
	set, err := loadRuleSet(cfg, flags.noBuiltinRules)
	if err != nil {
		return nil, err
	}
	if a.verbose {
		a.logger.Verbosef("loaded %d rules", set.Len())
	}
	home, _ := os.UserHomeDir()
	maxFiles := 0
	if cfg.FullSystem {
		maxFiles = 400000
	}
	var store *cache.Store
	rulesHash := ""
	if cfg.UseCache {
		cacheDir, err := os.UserCacheDir()
		if err != nil || cacheDir == "" {
			home, _ := os.UserHomeDir()
			cacheDir = filepath.Join(home, ".cache")
		}
		store = cache.Load(filepath.Join(cacheDir, "pkgv", "findings-cache.json"))
		rulesHash = cache.RulesHash(set)
		if a.verbose {
			a.logger.Verbosef("findings cache: %d entries", store.Len())
		}
	}
	opts := scanner.Options{
		Roots:              roots,
		Exclude:            cfg.Exclude,
		IgnorePaths:        cfg.IgnorePaths,
		IgnoreRules:        cfg.IgnoreRules,
		Jobs:               cfg.Jobs,
		MaxFileSize:        int64(cfg.MaxFileSize),
		MaxFindingsPerFile: cfg.MaxFindingsPerFile,
		IncludeHidden:      cfg.IncludeHidden,
		RespectGitignore:   cfg.RespectGitignore,
		RedactSecrets:      cfg.RedactSecrets,
		RuleSet:            set,
		Home:               home,
		NpmGlobal:          cfg.NpmGlobal,
		Verbose:            cfg.Verbose,
		Debug:              cfg.Verbose,
		IncludeBinaries:    cfg.IncludeBinaries,
		ScanArchives:       cfg.ScanArchives,
		FullSystem:         cfg.FullSystem,
		MaxFiles:           maxFiles,
		Cache:              store,
		CacheRulesHash:     rulesHash,
		Deep:               cfg.DeepScan,
	}
	available := map[string]scanner.Scanner{
		"repo":    repo.Scanner{},
		"npm":     npm.Scanner{},
		"deps":    deps.Scanner{},
		"tools":   tools.Scanner{},
		"system":  system.Scanner{},
		"history": history.Scanner{},
	}
	rep := model.NewReport(version.Version, roots, cfg.Scanners)
	var fatalErrors []error
	ran := 0
	for _, name := range cfg.Scanners {
		selected, ok := available[name]
		if !ok {
			continue
		}
		if a.verbose {
			a.logger.Verbosef("running scanner %s", name)
		}
		result, err := selected.Scan(ctx, opts)
		if err != nil {
			fatalErrors = append(fatalErrors, fmt.Errorf("%s: %w", name, err))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		ran++
		rep.Findings = append(rep.Findings, result.Findings...)
		rep.Components = append(rep.Components, result.Components...)
		rep.Errors = append(rep.Errors, result.Errors...)
		rep.Stats.FilesScanned += result.Stats.FilesScanned
		rep.Stats.FilesSkipped += result.Stats.FilesSkipped
		rep.Stats.BytesScanned += result.Stats.BytesScanned
	}
	if ran == 0 && len(fatalErrors) > 0 {
		return nil, fatalErrors[0]
	}
	if len(fatalErrors) > 0 {
		for _, err := range fatalErrors {
			rep.Errors = append(rep.Errors, model.ScanError{Scanner: "runner", Message: err.Error()})
		}
	}
	if cfg.CheckOSV && len(rep.Components) > 0 {
		if !cfg.Quiet {
			fmt.Fprintln(os.Stderr, "pkgv: checking dependencies against osv.dev (names+versions will be sent)")
		}
		osvCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		hits, err := osvquery.QueryBatch(osvCtx, nil, osvquery.DefaultBaseURL, rep.Components)
		cancel()
		if err != nil {
			rep.Errors = append(rep.Errors, model.ScanError{Scanner: "osv", Message: err.Error()})
		} else {
			for idx, vulns := range hits {
				comp := rep.Components[idx]
				for _, v := range vulns {
					msg := fmt.Sprintf("%s@%s (%s) is affected by %s", comp.Name, comp.CleanVersion, comp.Ecosystem, v.ID)
					if v.Summary != "" {
						msg += ": " + strings.TrimSpace(v.Summary)
					}
					rep.Findings = append(rep.Findings, model.Finding{
						RuleID: "deps/osv-vulnerability", Title: "known vulnerability (OSV)", Severity: model.SeverityHigh,
						Category: "deps", Confidence: "high", Scanner: "deps",
						File: comp.SourceFile, Message: msg,
						Remediation: "Upgrade to a fixed version; see the OSV advisory details.",
						References:  []string{"https://osv.dev/vulnerability/" + v.ID},
					})
				}
			}
		}
	}
	rep.Findings = report.Apply(rep.Findings, report.Options{
		MinSeverity: cfg.Severity,
		IgnoreRules: cfg.IgnoreRules,
		IgnorePaths: cfg.IgnorePaths,
	})
	if cfg.Baseline != "" {
		loaded, err := baseline.Load(cfg.Baseline)
		if err != nil {
			return nil, fmt.Errorf("load baseline: %w", err)
		}
		removed := loaded.Filter(rep)
		if a.verbose && removed > 0 {
			a.logger.Verbosef("baseline suppressed %d findings", removed)
		}
	}
	rep.Finalize()
	for _, scanErr := range rep.Errors {
		if a.verbose {
			a.logger.Verbosef("scan error [%s] %s: %s", scanErr.Scanner, scanErr.Path, scanErr.Message)
		}
	}
	return rep, nil
}

func loadRuleSet(cfg config.Config, noBuiltin bool) (*rules.Set, error) {
	set := rules.NewSet()
	if !noBuiltin {
		builtin, err := rules.LoadBuiltin()
		if err != nil {
			return nil, fmt.Errorf("load built-in rules: %w", err)
		}
		set = builtin
	}
	if len(cfg.Rules) > 0 {
		user, err := rules.LoadPaths(cfg.Rules)
		if err != nil {
			return nil, fmt.Errorf("load user rules: %w", err)
		}
		if err := set.Merge(user); err != nil {
			return nil, err
		}
	}
	if set.Len() == 0 {
		return nil, fmt.Errorf("no rules loaded")
	}
	return set, nil
}

func writeReport(cmd *cobra.Command, a *app, cfg config.Config, rep *model.Report, flags *scanFlags) error {
	writer := cmd.OutOrStdout()
	var file *os.File
	if flags.output != "" {
		path := config.ExpandHome(flags.output)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		created, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		file = created
		writer = file
		defer file.Close()
	}
	color := !cfg.NoColor && output.IsTerminal(writer) && cfg.Format == "table"
	if err := output.Write(rep, output.Options{
		Format:    cfg.Format,
		Writer:    writer,
		Color:     color,
		NoSummary: flags.noSummary,
		Quiet:     cfg.Quiet,
	}); err != nil {
		return err
	}
	if file != nil && !cfg.Quiet {
		counts := rep.Counts()
		fmt.Fprintf(cmd.ErrOrStderr(), "report written to %s (%d findings: %d critical, %d high)\n",
			flags.output, len(rep.Findings), counts[model.SeverityCritical], counts[model.SeverityHigh])
	}
	return nil
}

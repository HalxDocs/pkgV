package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"

	"github.com/HalxDocs/pkgV/internal/baseline"
	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/detonate"
	"github.com/HalxDocs/pkgV/internal/lang"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/output"
	"github.com/HalxDocs/pkgV/internal/rules"
	"github.com/HalxDocs/pkgV/internal/scanner"
	"github.com/HalxDocs/pkgV/internal/version"
	"github.com/spf13/cobra"
)

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print build information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintln(cmd.OutOrStdout(), version.Get().String())
		},
	}
}

func newScannersCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "scanners",
		Short: "List available scanners",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tDESCRIPTION")
			for _, name := range scanner.Names {
				fmt.Fprintf(w, "%s\t%s\n", name, scanner.Descriptions[name])
			}
			_ = w.Flush()
		},
	}
}

func newLanguagesCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "languages",
		Short: "List recognized languages, file types, and ecosystems",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "LANGUAGE\tEXTENSIONS\tECOSYSTEM\tCATEGORY")
			for _, info := range lang.All() {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", info.Name, strings.Join(info.Exts, ","), info.Ecosystem, info.Category)
			}
			_ = w.Flush()
		},
	}
}

func newInitCommand(a *app) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init [path]",
		Short: "Write a default .pkgv.yaml configuration",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			path := filepath.Join(dir, ".pkgv.yaml")
			if _, err := os.Stat(path); err == nil && !force {
				return fmt.Errorf("%s already exists (use --force to overwrite)", path)
			}
			content := `# pkgV configuration — see docs/CONFIGURATION.md
scanners: [repo, npm, deps, tools]
severity: low
fail_on: high
format: table
jobs: 0
max_file_size: 2MiB
max_findings_per_file: 500
include_hidden: true
respect_gitignore: true
redact_secrets: true
npm_global: true
exclude: []
ignore_paths: []
ignore_rules: []
rules: []
`
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s\n", path)
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config")
	return cmd
}

func newDoctorCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check the local environment for pkgV",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "pkgV:        %s\n", version.Get().String())
			fmt.Fprintf(out, "Go:          %s\n", runtime.Version())
			fmt.Fprintf(out, "OS/Arch:     %s/%s\n", runtime.GOOS, runtime.GOARCH)
			fmt.Fprintf(out, "CPUs:        %d\n", runtime.NumCPU())
			if home, err := os.UserHomeDir(); err == nil {
				fmt.Fprintf(out, "Home:        %s\n", home)
			}
			set, err := rules.LoadBuiltin()
			if err != nil {
				return fmt.Errorf("built-in rules failed to load: %w", err)
			}
			fmt.Fprintf(out, "Rules:       %d (%s)\n", set.Len(), strings.Join(set.Categories(), ", "))
			cfgPath := config.Discover(".")
			if cfgPath == "" {
				fmt.Fprintln(out, "Config:      none found (defaults in use)")
			} else {
				cfg, err := config.Load(cfgPath)
				if err != nil {
					return fmt.Errorf("config %s: %w", cfgPath, err)
				}
				fmt.Fprintf(out, "Config:      %s (scanners=%s format=%s)\n", cfgPath, strings.Join(cfg.Scanners, ","), cfg.Format)
			}
			for _, tool := range []string{"node", "npm", "python3", "git", "bwrap", "strace"} {
				if p, err := lookPath(tool); err == nil {
					fmt.Fprintf(out, "%-13s %s\n", tool+":", p)
				} else {
					fmt.Fprintf(out, "%-13s not found\n", tool+":")
					if tool == "bwrap" {
						fmt.Fprintf(out, "%-13s detonate needs it: %s\n", "", detonate.InstallHint())
					}
				}
			}
			// Smoke-test a tiny in-memory scan.
			rep := model.NewReport(version.Version, []string{"."}, []string{"repo"})
			rep.StartedAt = rep.StartedAt.Add(0)
			rep.Finalize()
			if err := output.Write(rep, output.Options{Format: "json", Writer: discard{}}); err != nil {
				return err
			}
			fmt.Fprintln(out, "Status:      OK")
			return nil
		},
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func lookPath(name string) (string, error) {
	return execLookPath(name)
}

func newBaselineCommand(a *app) *cobra.Command {
	var outputPath string
	var force bool
	cmd := &cobra.Command{
		Use:   "baseline",
		Short: "Record current findings as an accepted baseline",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := a.loadConfig()
			if err != nil {
				return err
			}
			if flags := cmd.Flags(); flags.Lookup("format") != nil {
				cfg.Format = "table"
			}
			// Reuse the scan pipeline by constructing minimal scan flags.
			roots := args
			if len(roots) == 0 {
				roots = []string{"."}
			}
			path := outputPath
			if path == "" {
				path = ".pkgv-baseline.json"
			}
			if _, err := os.Stat(path); err == nil && !force {
				return fmt.Errorf("%s already exists (use --force to overwrite)", path)
			}
			_ = cfg
			rep, err := executeScan(context.Background(), a, cfg, roots, &scanFlags{})
			if err != nil {
				return err
			}
			bl := baseline.New(rep)
			if err := baseline.Save(path, bl); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "baseline: %d fingerprints written to %s (%d findings suppressed next time)\n", len(bl.Fingerprints), path, len(rep.Findings))
			return nil
		},
	}
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "baseline file (default .pkgv-baseline.json)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing baseline")
	return cmd
}

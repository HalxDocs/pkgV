// Package cli implements the pkgv command-line interface.
package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/log"
	"github.com/HalxDocs/pkgV/internal/version"
	"github.com/spf13/cobra"
)

// ErrFindings indicates that the scan completed and found issues at or above
// the configured failure threshold.
var ErrFindings = errors.New("findings at or above failure threshold")

// ExitError carries a process exit code through Cobra.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

type app struct {
	configPath string
	noColor    bool
	verbose    bool
	quiet      bool
	logger     *log.Logger
}

// Execute runs the CLI and returns a process exit code.
func Execute() int {
	root := NewRoot()
	err := root.Execute()
	if err == nil {
		return 0
	}
	var exit *ExitError
	if errors.As(err, &exit) {
		if exit.Err != nil && !errors.Is(exit.Err, ErrFindings) {
			fmt.Fprintln(os.Stderr, "pkgv:", exit.Err)
		}
		return exit.Code
	}
	fmt.Fprintln(os.Stderr, "pkgv:", err)
	return 2
}

// NewRoot builds the command tree.
func NewRoot() *cobra.Command {
	a := &app{}
	root := &cobra.Command{
		Use:           "pkgv",
		Short:         "Scan repositories, npm packages, and local tools for malicious or suspicious content",
		Long:          "pkgV is a read-only supply-chain and host compromise scanner for source trees, npm projects, AI tooling, and local system configuration.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version.Get().String(),
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			level := log.LevelNormal
			if a.quiet {
				level = log.LevelQuiet
			}
			if a.verbose {
				level = log.LevelVerbose
			}
			if a.verbose && a.quiet {
				return errors.New("--verbose and --quiet cannot be used together")
			}
			a.logger = log.New(os.Stderr, level)
			return nil
		},
	}
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)
	root.PersistentFlags().StringVar(&a.configPath, "config", "", "path to .pkgv.yaml (default: search upward)")
	root.PersistentFlags().BoolVar(&a.noColor, "no-color", false, "disable ANSI colors")
	root.PersistentFlags().BoolVarP(&a.verbose, "verbose", "v", false, "verbose diagnostics")
	root.PersistentFlags().BoolVarP(&a.quiet, "quiet", "q", false, "suppress non-essential output")
	root.AddCommand(newScanCommand(a))
	root.AddCommand(newRulesCommand(a))
	root.AddCommand(newBaselineCommand(a))
	root.AddCommand(newInitCommand(a))
	root.AddCommand(newDoctorCommand(a))
	root.AddCommand(newScannersCommand(a))
	root.AddCommand(newLanguagesCommand(a))
	root.AddCommand(newGraphCommand(a))
	root.AddCommand(newQuarantineCommand(a))
	root.AddCommand(newWatchCommand(a))
	root.AddCommand(newDetonateCommand(a))
	root.AddCommand(newVersionCommand())
	return root
}

func (a *app) loadConfig() (config.Config, string, error) {
	path := a.configPath
	explicit := path != ""
	if path == "" {
		path = config.Discover(".")
	}
	cfg := config.Default()
	if path != "" {
		loaded, err := config.Load(path)
		if err != nil {
			if explicit {
				return cfg, path, err
			}
			return cfg, path, fmt.Errorf("load config %s: %w", path, err)
		}
		cfg = loaded
	}
	if err := cfg.ApplyEnv(); err != nil {
		return cfg, path, err
	}
	cfg.NoColor = cfg.NoColor || a.noColor
	cfg.Quiet = cfg.Quiet || a.quiet
	cfg.Verbose = cfg.Verbose || a.verbose
	return cfg, path, nil
}

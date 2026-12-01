package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/HalxDocs/pkgV/internal/detonate"
	"github.com/HalxDocs/pkgV/internal/engine"
	"github.com/HalxDocs/pkgV/internal/rules"
	"github.com/spf13/cobra"
)

func newDetonateCommand(a *app) *cobra.Command {
	var dir string
	var allowNet, keep, noTrace, installBwrap bool
	var timeoutSec int
	cmd := &cobra.Command{
		Use:   "detonate [flags] -- <command...>",
		Short: "Run a command on untrusted code inside a bubblewrap sandbox",
		Long:  "Detonate copies a directory, runs your command on the copy inside bubblewrap (no network, fresh PID namespace, read-only host view, strace capture), then reports filesystem changes and scans anything dropped. This DOES execute the command — inside the sandbox only. Example: pkgv detonate --dir ./suspect -- npm install",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("no command given (usage: pkgv detonate -- <command...>)")
			}
			if installBwrap {
				fmt.Fprintln(cmd.ErrOrStderr(), "pkgv detonate: installing bubblewrap (may prompt for sudo)...")
				if err := detonate.Install(); err != nil {
					return err
				}
				fmt.Fprintln(cmd.ErrOrStderr(), "pkgv detonate: bubblewrap ready")
			}
			runnerName, err := detonate.RunnerAvailable()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(cmd.ErrOrStderr(), "pkgv detonate: running untrusted code via %s (network disabled unless --allow-net)\n", runnerName)
			res, err := detonate.Run(context.Background(), detonate.Options{
				SourceDir: dir,
				Command:   args,
				Timeout:   time.Duration(timeoutSec) * time.Second,
				AllowNet:  allowNet,
				Trace:     !noTrace,
				KeepWork:  keep,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "exit=%d timeout=%v duration=%dms\n", res.ExitCode, res.TimedOut, res.DurationMS)
			if res.WorkDir != "" {
				fmt.Fprintf(out, "work copy kept at: %s\n", res.WorkDir)
			}
			section := func(title string, items []string) {
				if len(items) == 0 {
					return
				}
				fmt.Fprintf(out, "%s (%d):\n", title, len(items))
				for _, it := range items {
					fmt.Fprintln(out, "  "+it)
				}
			}
			section("created", res.Created)
			section("modified", res.Modified)
			section("deleted", res.Deleted)
			section("created in /tmp", res.TmpCreated)
			if res.TraceLines > 0 {
				fmt.Fprintf(out, "trace: %d lines, %d connect() calls\n", res.TraceLines, res.Connects)
				section("execve targets", res.Execves)
				section("connect destinations", res.ConnectDest)
			}
			if strings.TrimSpace(res.Stdout) != "" {
				fmt.Fprintf(out, "--- stdout (truncated) ---\n%s\n", truncateText(res.Stdout, 4000))
			}
			if strings.TrimSpace(res.Stderr) != "" {
				fmt.Fprintf(out, "--- stderr (truncated) ---\n%s\n", truncateText(res.Stderr, 4000))
			}
			// Scan what the run dropped/modified (contents captured pre-cleanup).
			if len(res.DroppedContents) > 0 {
				if set, err := rules.LoadBuiltin(); err == nil {
					eng := engine.New(set, engine.Options{Scanner: "repo", RedactSecrets: true, MaxFindingsPerFile: 50})
					var rels []string
					for rel := range res.DroppedContents {
						rels = append(rels, rel)
					}
					sort.Strings(rels)
					for _, rel := range rels {
						for _, f := range eng.ScanFile(rel, res.DroppedContents[rel]) {
							fmt.Fprintf(out, "DROPPED-FILE %s %s %s: %s\n", strings.ToUpper(f.Severity.String()), f.RuleID, f.Location(), f.Message)
						}
					}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", ".", "directory to copy and detonate in")
	cmd.Flags().BoolVar(&allowNet, "allow-net", false, "allow network access inside the sandbox (default: blocked)")
	cmd.Flags().BoolVar(&keep, "keep", false, "keep the detonated work copy afterwards")
	cmd.Flags().BoolVar(&noTrace, "no-trace", false, "disable strace capture")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 60, "timeout in seconds")
	cmd.Flags().BoolVar(&installBwrap, "install-bwrap", false, "install bubblewrap via your package manager if missing (may prompt for sudo)")
	return cmd
}

func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n...[truncated]"
}

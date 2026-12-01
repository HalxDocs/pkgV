package cli

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/output"
	"github.com/HalxDocs/pkgV/internal/version"
	"github.com/HalxDocs/pkgV/internal/walker"
	"github.com/spf13/cobra"
)

type fileSig struct {
	ModTime time.Time
	Size    int64
}

func snapshotRoots(ctx context.Context, roots []string, includeHidden bool) map[string]fileSig {
	out := map[string]fileSig{}
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			out[root] = fileSig{ModTime: info.ModTime(), Size: info.Size()}
			continue
		}
		_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if entry.IsDir() {
				if _, skip := walker.DefaultDirs[entry.Name()]; skip {
					return fs.SkipDir
				}
				if !includeHidden && strings.HasPrefix(entry.Name(), ".") {
					return fs.SkipDir
				}
				return nil
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return nil
			}
			out[path] = fileSig{ModTime: info.ModTime(), Size: info.Size()}
			return nil
		})
	}
	return out
}

// diffSnapshots returns changed-or-new paths and deleted paths.
func diffSnapshots(prev, next map[string]fileSig) (changed, deleted []string) {
	for p, sig := range next {
		old, ok := prev[p]
		if !ok || old.Size != sig.Size || !old.ModTime.Equal(sig.ModTime) {
			changed = append(changed, p)
		}
	}
	for p := range prev {
		if _, ok := next[p]; !ok {
			deleted = append(deleted, p)
		}
	}
	sort.Strings(changed)
	sort.Strings(deleted)
	return changed, deleted
}

func newWatchCommand(a *app) *cobra.Command {
	flags := &scanFlags{}
	var intervalSec int
	cmd := &cobra.Command{
		Use:   "watch [path...]",
		Short: "Watch files and alert on new suspicious findings",
		Long:  "Polls the given paths and re-scans only changed files, printing findings whose fingerprint has not been seen before. Combine with --cache for fast rescans. Ctrl+C stops.",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.resolveScanConfig(cmd, flags)
			if err != nil {
				return err
			}
			roots := args
			if len(roots) == 0 {
				roots = []string{"."}
			}
			for i := range roots {
				roots[i] = config.ExpandHome(roots[i])
			}
			if cfg.FullSystem {
				roots = []string{fullSystemRoot()}
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "pkgv watch: initial scan of %s (every %ds)\n", strings.Join(roots, ", "), intervalSec)

			rep, err := executeScan(ctx, a, cfg, roots, flags)
			if err != nil {
				return err
			}
			known := map[string]string{} // fingerprint -> file
			for _, f := range rep.Findings {
				known[f.Fingerprint] = f.File
			}
			if err := output.Write(rep, output.Options{Format: cfg.Format, Writer: out, Quiet: cfg.Quiet}); err != nil {
				return err
			}
			prev := snapshotRoots(ctx, roots, cfg.IncludeHidden)
			ticker := time.NewTicker(time.Duration(intervalSec) * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					fmt.Fprintln(out, "pkgv watch: stopped")
					return nil
				case <-ticker.C:
				}
				next := snapshotRoots(ctx, roots, cfg.IncludeHidden)
				changed, deleted := diffSnapshots(prev, next)
				prev = next
				for _, d := range deleted {
					for fp, file := range known {
						if file == d {
							delete(known, fp)
						}
					}
				}
				if len(changed) == 0 {
					continue
				}
				fmt.Fprintf(out, "pkgv watch: %d file(s) changed, rescanning...\n", len(changed))
				rep2, err := executeScan(ctx, a, cfg, changed, flags)
				if err != nil {
					if ctx.Err() != nil {
						return nil
					}
					fmt.Fprintf(cmd.ErrOrStderr(), "pkgv watch: rescan error: %v\n", err)
					continue
				}
				var fresh []model.Finding
				for _, f := range rep2.Findings {
					if _, seen := known[f.Fingerprint]; !seen {
						fresh = append(fresh, f)
						known[f.Fingerprint] = f.File
					}
				}
				// Prune known entries for changed files that vanished from findings.
				if len(fresh) == 0 {
					fmt.Fprintln(out, "pkgv watch: no new findings")
					continue
				}
				fmt.Fprintf(out, "pkgv watch: %d NEW finding(s):\n", len(fresh))
				nr := model.NewReport(version.Version, changed, cfg.Scanners)
				nr.Findings = fresh
				nr.Finalize()
				if err := output.Write(nr, output.Options{Format: cfg.Format, Writer: out, Quiet: true}); err != nil {
					return err
				}
			}
		},
	}
	bindScanFlags(cmd, flags)
	cmd.Flags().IntVar(&intervalSec, "interval", 2, "poll interval in seconds")
	return cmd
}

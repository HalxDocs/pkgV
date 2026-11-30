package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/HalxDocs/pkgV/internal/depgraph"
	"github.com/spf13/cobra"
)

func newGraphCommand(a *app) *cobra.Command {
	var format, blast string
	var cycles bool
	cmd := &cobra.Command{
		Use:   "graph [path...]",
		Short: "Build a dependency graph from lockfiles (npm, Cargo, Composer)",
		Long:  "Parses package-lock.json, Cargo.lock, and composer.lock under the given paths and renders the dependency graph. Use --blast <package> to list everything that transitively depends on a package, and --cycles to detect dependency cycles.",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			roots := args
			if len(roots) == 0 {
				roots = []string{"."}
			}
			g, warnings, err := depgraph.Build(context.Background(), roots)
			if err != nil {
				return err
			}
			for _, w := range warnings {
				if a.verbose {
					a.logger.Verbosef("graph: %s", w)
				}
			}
			out := cmd.OutOrStdout()
			if blast != "" {
				impacted := g.BlastRadius(blast)
				fmt.Fprintf(out, "blast radius of %q: %d package(s) depend on it (transitively)\n", blast, len(impacted))
				for _, id := range impacted {
					fmt.Fprintln(out, "  "+id)
				}
				return nil
			}
			if cycles {
				found := g.Cycles(20)
				if len(found) == 0 {
					fmt.Fprintln(out, "no dependency cycles detected")
					return nil
				}
				for _, cyc := range found {
					fmt.Fprintln(out, "cycle: "+strings.Join(cyc, " -> "))
				}
				return &ExitError{Code: 1, Err: fmt.Errorf("%d dependency cycle(s) found", len(found))}
			}
			switch strings.ToLower(format) {
			case "", "dot":
				fmt.Fprint(out, g.RenderDOT())
			case "mermaid":
				fmt.Fprint(out, g.RenderMermaid())
			case "json":
				b, err := g.RenderJSON()
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(b))
			default:
				return fmt.Errorf("unsupported graph format %q (dot, mermaid, json)", format)
			}
			if a.verbose {
				a.logger.Verbosef("graph: %d nodes, %d edges", len(g.SortedNodes()), len(g.SortedEdges()))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "dot", "output format: dot|mermaid|json")
	cmd.Flags().StringVar(&blast, "blast", "", "list packages that transitively depend on this package name")
	cmd.Flags().BoolVar(&cycles, "cycles", false, "detect and print dependency cycles (exit 1 if found)")
	return cmd
}

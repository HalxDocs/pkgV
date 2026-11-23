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

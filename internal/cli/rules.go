package cli

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/rule"
	"github.com/HalxDocs/pkgV/internal/rules"
	"github.com/spf13/cobra"
)

func newRulesCommand(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Inspect and validate detection rules",
	}
	cmd.AddCommand(newRulesListCommand(a))
	cmd.AddCommand(newRulesExplainCommand(a))
	cmd.AddCommand(newRulesValidateCommand(a))
	return cmd
}


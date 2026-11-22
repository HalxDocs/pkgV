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

func loadRulesForInspection(a *app, paths []string, noBuiltin bool) (*rules.Set, error) {
	set := rules.NewSet()
	if !noBuiltin {
		builtin, err := rules.LoadBuiltin()
		if err != nil {
			return nil, err
		}
		set = builtin
	}
	if len(paths) > 0 {
		user, err := rules.LoadPaths(paths)
		if err != nil {
			return nil, err
		}
		if err := set.Merge(user); err != nil {
			return nil, err
		}
	}
	return set, nil
}

func newRulesListCommand(a *app) *cobra.Command {
	var category, severity, tag string
	var asJSON, noBuiltin bool
	var paths []string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List loaded rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			set, err := loadRulesForInspection(a, paths, noBuiltin)
			if err != nil {
				return err
			}
			var selected []*rule.Rule
			for _, compiled := range set.Rules {
				r := compiled.Rule
				if category != "" && !strings.EqualFold(r.Category, category) {
					continue
				}
				if severity != "" {
					want, err := model.ParseSeverity(severity)
					if err != nil {
						return err
					}
					if r.Severity != want {
						continue
					}
				}
				if tag != "" {
					found := false
					for _, item := range r.Tags {
						if strings.EqualFold(item, tag) {
							found = true
							break
						}
					}
					if !found {
						continue
					}
				}
				selected = append(selected, r)
			}
			sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
			if asJSON {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(selected)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(writer, "SEVERITY\tCATEGORY\tID\tTITLE")
			for _, r := range selected {
				fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", strings.ToUpper(r.Severity.String()), r.Category, r.ID, r.Title)
			}
			return writer.Flush()
		},
	}
	cmd.Flags().StringVar(&category, "category", "", "filter by category")
	cmd.Flags().StringVar(&severity, "severity", "", "filter by exact severity")
	cmd.Flags().StringVar(&tag, "tag", "", "filter by tag")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	cmd.Flags().StringSliceVar(&paths, "rules", nil, "additional rule files or directories")
	cmd.Flags().BoolVar(&noBuiltin, "no-builtin-rules", false, "do not load built-in rules")
	return cmd
}

func newRulesExplainCommand(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "explain <rule-id>",
		Short: "Show one rule in detail",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			set, err := loadRulesForInspection(a, nil, false)
			if err != nil {
				return err
			}
			compiled, ok := set.Get(args[0])
			if !ok {
				return fmt.Errorf("rule %q not found", args[0])
			}
			r := compiled.Rule
			if asJSON {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(r)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "ID:          %s\n", r.ID)
			fmt.Fprintf(out, "Title:       %s\n", r.Title)
			fmt.Fprintf(out, "Severity:    %s\n", r.Severity)
			fmt.Fprintf(out, "Category:    %s\n", r.Category)
			fmt.Fprintf(out, "Confidence:  %s\n", r.Confidence)
			fmt.Fprintf(out, "Type:        %s\n", r.Type)
			fmt.Fprintf(out, "Description: %s\n", r.Description)
			if r.Pattern != "" {
				fmt.Fprintf(out, "Pattern:     %s\n", r.Pattern)
			}
			for i, pattern := range r.Patterns {
				fmt.Fprintf(out, "Pattern[%d]:  %s\n", i, pattern)
			}
			if r.Mode != "" {
				fmt.Fprintf(out, "Mode:        %s\n", r.Mode)
			}
			if r.MinEntropy > 0 {
				fmt.Fprintf(out, "Entropy:     >= %.2f\n", r.MinEntropy)
			}
			if len(r.Paths.Include) > 0 {
				fmt.Fprintf(out, "Paths:       %s\n", r.Paths.Describe())
			}
			if len(r.FileTypes) > 0 {
				fmt.Fprintf(out, "File types:  %s\n", strings.Join(r.FileTypes, ", "))
			}
			if len(r.Keywords) > 0 {
				fmt.Fprintf(out, "Keywords:    %s\n", strings.Join(r.Keywords, ", "))
			}
			if len(r.Tags) > 0 {
				fmt.Fprintf(out, "Tags:        %s\n", strings.Join(r.Tags, ", "))
			}
			if r.Remediation != "" {
				fmt.Fprintf(out, "Remediation: %s\n", r.Remediation)
			}
			for _, ref := range r.References {
				fmt.Fprintf(out, "Reference:   %s\n", ref)
			}
			fmt.Fprintf(out, "Source:      %s\n", r.Source)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newRulesValidateCommand(a *app) *cobra.Command {
	var noBuiltin bool
	cmd := &cobra.Command{
		Use:   "validate [path...]",
		Short: "Validate rule files",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && noBuiltin {
				return fmt.Errorf("provide at least one rule path")
			}
			set, err := loadRulesForInspection(a, args, noBuiltin)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "OK: %d rules across %d categories\n", set.Len(), len(set.Categories()))
			return nil
		},
	}
	cmd.Flags().BoolVar(&noBuiltin, "no-builtin-rules", false, "validate only the supplied paths")
	return cmd
}

// Package output renders pkgV reports in human and machine formats.
package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/HalxDocs/pkgV/internal/model"
)

// Options controls report rendering.
type Options struct {
	Format    string
	Writer    io.Writer
	Color     bool
	NoSummary bool
	Quiet     bool
}

// Formats lists supported output formats.
var Formats = []string{"table", "json", "jsonl", "sarif", "markdown", "csv", "cyclonedx"}

// Write renders a report.
func Write(report *model.Report, opts Options) error {
	if opts.Writer == nil {
		opts.Writer = os.Stdout
	}
	switch strings.ToLower(opts.Format) {
	case "", "table":
		return writeTable(report, opts)
	case "json":
		return writeJSON(report, opts)
	case "jsonl":
		return writeJSONL(report, opts)
	case "sarif":
		return writeSARIF(report, opts)
	case "markdown", "md":
		return writeMarkdown(report, opts)
	case "csv":
		return writeCSV(report, opts)
	case "cyclonedx":
		return writeCycloneDX(report, opts)
	default:
		return fmt.Errorf("unsupported output format %q", opts.Format)
	}
}

func severityColor(severity model.Severity) string {
	switch severity {
	case model.SeverityCritical:
		return "\x1b[1;35m"
	case model.SeverityHigh:
		return "\x1b[1;31m"
	case model.SeverityMedium:
		return "\x1b[1;33m"
	case model.SeverityLow:
		return "\x1b[36m"
	default:
		return "\x1b[2m"
	}
}

func paint(enabled bool, color, text string) string {
	if !enabled {
		return text
	}
	return color + text + "\x1b[0m"
}

func writeTable(report *model.Report, opts Options) error {
	out := opts.Writer
	if !opts.Quiet {
		fmt.Fprintf(out, "pkgV %s — scan of %s\n", report.Version, strings.Join(report.Roots, ", "))
		fmt.Fprintln(out)
	}
	if len(report.Findings) == 0 {
		if !opts.Quiet {
			fmt.Fprintln(out, paint(opts.Color, "\x1b[32m", "No findings."))
		}
	} else {
		writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(writer, "SEVERITY\tRULE\tLOCATION\tMESSAGE")
		for _, finding := range report.Findings {
			severity := strings.ToUpper(finding.Severity.String())
			severity = paint(opts.Color, severityColor(finding.Severity), severity)
			message := finding.Message
			if finding.Snippet != "" {
				message += "  |  " + finding.Snippet
			}
			fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", severity, finding.RuleID, finding.Location(), truncate(message, 180))
		}
		if err := writer.Flush(); err != nil {
			return err
		}
	}
	if opts.NoSummary || opts.Quiet {
		return nil
	}
	fmt.Fprintln(out)
	writeSummary(out, report, opts.Color)
	return nil
}

func writeSummary(out io.Writer, report *model.Report, color bool) {
	counts := report.Counts()
	parts := make([]string, 0, 5)
	for _, severity := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
		if counts[severity] == 0 {
			continue
		}
		label := fmt.Sprintf("%d %s", counts[severity], severity)
		parts = append(parts, paint(color, severityColor(severity), label))
	}
	summary := "No findings"
	if len(parts) > 0 {
		summary = strings.Join(parts, ", ")
	}
	fmt.Fprintf(out, "Findings: %s\n", summary)
	fmt.Fprintf(out, "Files: %d scanned, %d skipped; %s in %s\n",
		report.Stats.FilesScanned, report.Stats.FilesSkipped, humanBytes(report.Stats.BytesScanned), humanDuration(time.Duration(report.DurationMS)*time.Millisecond))
	if len(report.Errors) > 0 {
		fmt.Fprintf(out, "Errors: %d (rerun with --verbose for details)\n", len(report.Errors))
	}
}

func writeJSON(report *model.Report, opts Options) error {
	encoder := json.NewEncoder(opts.Writer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}

func writeJSONL(report *model.Report, opts Options) error {
	encoder := json.NewEncoder(opts.Writer)
	encoder.SetEscapeHTML(false)
	for _, finding := range report.Findings {
		if err := encoder.Encode(finding); err != nil {
			return err
		}
	}
	return nil
}

func writeMarkdown(report *model.Report, opts Options) error {
	out := opts.Writer
	fmt.Fprintf(out, "# pkgV scan report\n\n")
	fmt.Fprintf(out, "- **Version:** %s\n", report.Version)
	fmt.Fprintf(out, "- **Roots:** %s\n", strings.Join(report.Roots, ", "))
	fmt.Fprintf(out, "- **Scanners:** %s\n", strings.Join(report.Scanners, ", "))
	fmt.Fprintf(out, "- **Files:** %d scanned, %d skipped\n", report.Stats.FilesScanned, report.Stats.FilesSkipped)
	fmt.Fprintf(out, "- **Findings:** %d\n\n", len(report.Findings))
	if len(report.Findings) == 0 {
		fmt.Fprintln(out, "No findings.")
		return nil
	}
	for _, severity := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
		var group []model.Finding
		for _, finding := range report.Findings {
			if finding.Severity == severity {
				group = append(group, finding)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(out, "## %s (%d)\n\n", strings.Title(severity.String()), len(group))
		for _, finding := range group {
			fmt.Fprintf(out, "### `%s` — %s\n\n", finding.RuleID, finding.Title)
			fmt.Fprintf(out, "- **Location:** `%s`\n", finding.Location())
			fmt.Fprintf(out, "- **Scanner:** %s\n", finding.Scanner)
			fmt.Fprintf(out, "- **Message:** %s\n", finding.Message)
			if finding.Snippet != "" {
				fmt.Fprintf(out, "- **Snippet:** `%s`\n", strings.ReplaceAll(finding.Snippet, "`", "'"))
			}
			if finding.Remediation != "" {
				fmt.Fprintf(out, "- **Remediation:** %s\n", finding.Remediation)
			}
			if len(finding.References) > 0 {
				fmt.Fprintf(out, "- **References:** %s\n", strings.Join(finding.References, ", "))
			}
			fmt.Fprintln(out)
		}
	}
	if len(report.Errors) > 0 {
		fmt.Fprintf(out, "## Scan errors (%d)\n\n", len(report.Errors))
		for _, scanErr := range report.Errors {
			fmt.Fprintf(out, "- `%s` %s: %s\n", scanErr.Scanner, scanErr.Path, scanErr.Message)
		}
	}
	return nil
}

func writeCSV(report *model.Report, opts Options) error {
	writer := csv.NewWriter(opts.Writer)
	defer writer.Flush()
	if err := writer.Write([]string{"severity", "rule_id", "title", "scanner", "category", "file", "line", "column", "message", "fingerprint"}); err != nil {
		return err
	}
	for _, finding := range report.Findings {
		if err := writer.Write([]string{
			finding.Severity.String(), finding.RuleID, finding.Title, finding.Scanner, finding.Category,
			finding.File, fmt.Sprint(finding.Line), fmt.Sprint(finding.Column), finding.Message, finding.Fingerprint,
		}); err != nil {
			return err
		}
	}
	return writer.Error()
}

func humanBytes(value int64) string {
	const unit = 1024
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	div, exp := int64(unit), 0
	for n := value / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(value)/float64(div), "KMGTPE"[exp])
}

func humanDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

func truncate(value string, max int) string {
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}

// IsTerminal reports whether w is a character device.
func IsTerminal(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// SortedRuleIDs returns unique rule IDs from a report.
func SortedRuleIDs(report *model.Report) []string {
	seen := make(map[string]struct{})
	for _, finding := range report.Findings {
		seen[finding.RuleID] = struct{}{}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

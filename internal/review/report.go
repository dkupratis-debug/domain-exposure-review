package review

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	FormatText     = "text"
	FormatJSON     = "json"
	FormatMarkdown = "markdown"
)

// WriteReport writes a deterministic report in the requested format.
func WriteReport(w io.Writer, report Report, format string) error {
	switch format {
	case FormatText, "":
		_, err := io.WriteString(w, FormatTextReport(report))
		return err
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(report)
	case FormatMarkdown:
		_, err := io.WriteString(w, FormatMarkdownReport(report))
		return err
	default:
		return fmt.Errorf("unsupported format %q (want text, json, or markdown)", format)
	}
}

// FormatTextReport renders a plain-text report.
func FormatTextReport(report Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "domain-exposure-review\n")
	fmt.Fprintf(&b, "snapshot_at: %s\n", report.SnapshotAt)
	fmt.Fprintf(&b, "organization: %s (%s)\n", report.Organization.Name, report.Organization.PrimaryDomain)
	fmt.Fprintf(&b, "findings: %d\n", report.FindingCount)
	if report.FindingCount == 0 {
		b.WriteString("\nNo findings.\n")
		return b.String()
	}
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "\n[%s] %s  %s\n", strings.ToUpper(string(f.Severity)), f.Kind, f.Subject)
		fmt.Fprintf(&b, "  title: %s\n", f.Title)
		fmt.Fprintf(&b, "  confidence: %s\n", f.Confidence)
		b.WriteString("  evidence:\n")
		for _, ev := range f.Evidence {
			fmt.Fprintf(&b, "    - %s: %s\n", ev.Source, ev.Detail)
		}
		fmt.Fprintf(&b, "  does not prove: %s\n", f.Limitation)
	}
	return b.String()
}

// FormatMarkdownReport renders a Markdown report.
func FormatMarkdownReport(report Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Domain exposure review\n\n")
	fmt.Fprintf(&b, "- snapshot_at: `%s`\n", report.SnapshotAt)
	fmt.Fprintf(&b, "- organization: %s (`%s`)\n", report.Organization.Name, report.Organization.PrimaryDomain)
	fmt.Fprintf(&b, "- findings: %d\n", report.FindingCount)
	if report.FindingCount == 0 {
		b.WriteString("\nNo findings.\n")
		return b.String()
	}
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "\n## %s: %s `%s`\n\n", strings.ToUpper(string(f.Severity)), f.Title, f.Subject)
		fmt.Fprintf(&b, "- kind: `%s`\n", f.Kind)
		fmt.Fprintf(&b, "- confidence: %s\n", f.Confidence)
		b.WriteString("- evidence:\n")
		for _, ev := range f.Evidence {
			fmt.Fprintf(&b, "  - `%s`: %s\n", ev.Source, ev.Detail)
		}
		fmt.Fprintf(&b, "- does not prove: %s\n", f.Limitation)
	}
	return b.String()
}

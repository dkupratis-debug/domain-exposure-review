package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/dkupratis-debug/domain-exposure-review/internal/review"
)

// Exit codes:
//
//	0  analysis completed and the snapshot produced no findings
//	1  usage error or invalid snapshot
//	2  analysis completed and the snapshot produced one or more findings
const (
	exitOK       = 0
	exitError    = 1
	exitFindings = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("domain-exposure-review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	snapshotPath := fs.String("snapshot", "", "path to a local JSON snapshot")
	format := fs.String("format", review.FormatText, "output format: text, json, or markdown")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: domain-exposure-review -snapshot FILE [-format text|json|markdown]\n\n")
		fmt.Fprintf(stderr, "Review a local domain snapshot. The tool makes no network requests.\n\n")
		fmt.Fprintf(stderr, "Exit codes:\n")
		fmt.Fprintf(stderr, "  0  no findings\n")
		fmt.Fprintf(stderr, "  1  usage error or invalid snapshot\n")
		fmt.Fprintf(stderr, "  2  one or more findings\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return exitError
	}
	if *snapshotPath == "" {
		fmt.Fprintln(stderr, "missing required -snapshot path")
		fs.Usage()
		return exitError
	}
	switch *format {
	case review.FormatText, review.FormatJSON, review.FormatMarkdown:
	default:
		fmt.Fprintf(stderr, "unsupported format %q (want text, json, or markdown)\n", *format)
		return exitError
	}

	model, err := review.Load(*snapshotPath)
	if err != nil {
		fmt.Fprintf(stderr, "invalid snapshot: %v\n", err)
		return exitError
	}
	report := review.Analyze(model)
	if err := review.WriteReport(stdout, report, *format); err != nil {
		fmt.Fprintf(stderr, "write report: %v\n", err)
		return exitError
	}
	if report.FindingCount > 0 {
		return exitFindings
	}
	return exitOK
}

// Command docguard scans documents for hidden or manipulative content --
// invisible Unicode, Unicode "tag" steganography, homoglyph tricks,
// CSS-hidden HTML, known prompt-injection phrases, and suspicious
// base64 blobs -- the kind of thing that's invisible to a human skimming
// a document but fully visible to an LLM reading it as RAG context.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/stell2026/docguard/internal/scan"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("docguard", flag.ContinueOnError)
	fs.Usage = func() { printUsage(fs) }

	var (
		extList = fs.String("ext", "", "Comma-separated list of extensions to scan, e.g. \"md,html,txt\" (default: txt,md,mdx,html,htm,csv,json,yaml,yml)")
		workers = fs.Int("workers", runtime.NumCPU(), "Number of concurrent worker goroutines")
		jsonOut = fs.Bool("json", false, "Output findings as JSON instead of text")
		failOn  = fs.String("fail-on", "high", "Minimum severity that causes a non-zero exit code: high, medium, low, or none")
		maxSize = fs.Int64("max-file-size", 0, "Skip files larger than this many bytes (default: 10MiB)")
	)

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "docguard: exactly one path argument is required (file or directory)")
		printUsage(fs)
		return 2
	}
	root := fs.Arg(0)

	opts := scan.Options{
		Workers:          *workers,
		MaxFileSizeBytes: *maxSize,
	}
	if *extList != "" {
		opts.Extensions = map[string]bool{}
		for _, e := range strings.Split(*extList, ",") {
			e = strings.TrimSpace(e)
			if e == "" {
				continue
			}
			if !strings.HasPrefix(e, ".") {
				e = "." + e
			}
			opts.Extensions[strings.ToLower(e)] = true
		}
	}

	var failThreshold scan.Severity
	switch strings.ToLower(*failOn) {
	case "high":
		failThreshold = scan.SeverityHigh
	case "medium":
		failThreshold = scan.SeverityMedium
	case "low":
		failThreshold = scan.SeverityLow
	case "none":
		failThreshold = ""
	default:
		fmt.Fprintf(os.Stderr, "docguard: invalid --fail-on value %q (want high, medium, low, or none)\n", *failOn)
		return 2
	}

	findings, scanErr := scan.ScanPath(root, opts)
	if scanErr != nil {
		fmt.Fprintln(os.Stderr, scanErr)
		// Non-fatal: some files may have been unreadable/skipped, but we
		// still had partial results, so continue to report those.
	}

	if *jsonOut {
		if err := scan.WriteJSON(os.Stdout, findings); err != nil {
			fmt.Fprintln(os.Stderr, "docguard: failed to write JSON:", err)
			return 1
		}
	} else {
		scan.WriteText(os.Stdout, findings)
	}

	if failThreshold != "" {
		highest := scan.HighestSeverity(findings)
		if highest != "" && highest.AtLeast(failThreshold) {
			return 1
		}
	}
	return 0
}

func printUsage(fs *flag.FlagSet) {
	fmt.Fprintln(os.Stderr, `docguard - detect hidden/manipulative content aimed at LLMs in documents

Usage: docguard [options] <path>

<path> is a file or a directory to scan recursively.

Options:`)
	fs.PrintDefaults()
	fmt.Fprintln(os.Stderr, `
Examples:
  docguard ./knowledge-base
  docguard --ext md,html --json ./docs > report.json
  docguard --fail-on medium ./docs   # for CI: non-zero exit on medium+ findings`)
}

package scan

import (
	"encoding/json"
	"fmt"
	"io"
)

// WriteText prints findings as a human-readable, grep-friendly list,
// one per line, plus a short summary at the end.
func WriteText(w io.Writer, findings []Finding) {
	if len(findings) == 0 {
		fmt.Fprintln(w, "No issues found.")
		return
	}
	for _, f := range findings {
		fmt.Fprintln(w, f.String())
		if f.Snippet != "" {
			fmt.Fprintf(w, "    -> %s\n", f.Snippet)
		}
	}
	counts := CountBySeverity(findings)
	fmt.Fprintf(w, "\n%d finding(s): %d high, %d medium, %d low\n",
		len(findings), counts[SeverityHigh], counts[SeverityMedium], counts[SeverityLow])
}

// WriteJSON prints findings as a JSON array, always -- even when empty --
// so downstream tooling can parse the output unconditionally.
func WriteJSON(w io.Writer, findings []Finding) error {
	if findings == nil {
		findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

// CountBySeverity tallies findings per severity level.
func CountBySeverity(findings []Finding) map[Severity]int {
	counts := map[Severity]int{SeverityHigh: 0, SeverityMedium: 0, SeverityLow: 0}
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

// HighestSeverity returns the most severe level present, or "" if
// findings is empty.
func HighestSeverity(findings []Finding) Severity {
	highest := Severity("")
	for _, f := range findings {
		if highest == "" || f.Severity.AtLeast(highest) {
			highest = f.Severity
		}
	}
	return highest
}

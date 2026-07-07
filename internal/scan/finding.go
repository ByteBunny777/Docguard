// Package scan implements detection of hidden or manipulative content in
// text/HTML/Markdown documents -- the kind of content that is invisible or
// meaningless to a human reader but gets parsed and acted on by an LLM when
// the document is ingested into a RAG pipeline or otherwise fed as context.
package scan

import "fmt"

// Severity indicates how confident/serious a finding is.
type Severity string

const (
	SeverityHigh   Severity = "high"
	SeverityMedium Severity = "medium"
	SeverityLow    Severity = "low"
)

// severityRank gives severities a total order for --fail-on comparisons.
var severityRank = map[Severity]int{
	SeverityLow:    1,
	SeverityMedium: 2,
	SeverityHigh:   3,
}

// AtLeast reports whether s is at least as severe as other.
func (s Severity) AtLeast(other Severity) bool {
	return severityRank[s] >= severityRank[other]
}

// Category identifies what kind of hidden-content pattern was matched.
type Category string

const (
	CategoryInvisibleUnicode Category = "invisible-unicode"
	CategoryTagSmuggling     Category = "unicode-tag-smuggling"
	CategoryHomoglyph        Category = "homoglyph"
	CategoryHiddenHTML       Category = "hidden-html"
	CategorySuspiciousPhrase Category = "suspicious-phrase"
	CategoryEncodedBlob      Category = "encoded-blob"
)

// Finding is a single detected issue within a file.
type Finding struct {
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Category Category `json:"category"`
	Severity Severity `json:"severity"`
	Snippet  string   `json:"snippet"`
	Detail   string   `json:"detail"`
}

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d:%d [%s/%s] %s", f.File, f.Line, f.Column, f.Severity, f.Category, f.Detail)
}

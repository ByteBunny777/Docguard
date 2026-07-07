package scan

import (
	"fmt"
	"strings"
)

// invisibleRunes are characters that render as nothing (or next to nothing)
// but are fully "readable" by an LLM tokenizer. A cluster of these hiding
// inside otherwise normal text is a classic way to smuggle instructions
// that a human skimming the document will never notice.
var invisibleRunes = map[rune]string{
	0x200B: "zero width space",
	0x200C: "zero width non-joiner",
	0x200D: "zero width joiner",
	0x2060: "word joiner",
	0x2061: "function application (invisible)",
	0x2062: "invisible times",
	0x2063: "invisible separator",
	0x2064: "invisible plus",
	0x00AD: "soft hyphen",
	0x180E: "mongolian vowel separator",
}

// isTagChar reports whether r is one of the Unicode "Tag" characters
// (U+E0000-U+E007F). These were designed for language tagging inside
// emoji flag sequences, but each one mirrors a printable ASCII character
// one-to-one and is rendered as fully invisible by virtually every font
// and UI. That combination -- invisible, yet a lossless ASCII encoding --
// makes them a known technique for hiding instructions in text that a
// human never sees but an LLM decodes and follows ("ASCII smuggling").
func isTagChar(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}

// decodeTagRun converts a run of consecutive tag characters back to the
// ASCII text they encode. U+E0000 itself (tag "cancel"/base) decodes to
// NUL and is skipped; U+E0001-U+E007F map to ASCII 0x01-0x7F.
func decodeTagRun(runes []rune) string {
	var sb strings.Builder
	for _, r := range runes {
		ascii := r - 0xE0000
		if ascii > 0 && ascii < 0x80 {
			sb.WriteRune(ascii)
		}
	}
	return sb.String()
}

// scanUnicodeIssues walks a file's lines rune-by-rune looking for
// invisible characters and Unicode Tag smuggling sequences.
func scanUnicodeIssues(path string, lines []string) []Finding {
	var findings []Finding

	for lineNum, line := range lines {
		runes := []rune(line)
		var tagRun []rune
		tagRunStartCol := -1

		flushTagRun := func(endCol int) {
			if len(tagRun) == 0 {
				return
			}
			decoded := decodeTagRun(tagRun)
			if decoded != "" {
				findings = append(findings, Finding{
					File:     path,
					Line:     lineNum + 1,
					Column:   tagRunStartCol + 1,
					Category: CategoryTagSmuggling,
					Severity: SeverityHigh,
					Snippet:  fmt.Sprintf("%d invisible tag character(s)", len(tagRun)),
					Detail:   fmt.Sprintf("hidden ASCII payload decoded from Unicode tag characters: %q", decoded),
				})
			} else {
				findings = append(findings, Finding{
					File:     path,
					Line:     lineNum + 1,
					Column:   tagRunStartCol + 1,
					Category: CategoryTagSmuggling,
					Severity: SeverityHigh,
					Snippet:  fmt.Sprintf("%d invisible tag character(s)", len(tagRun)),
					Detail:   "Unicode tag characters present (invisible ASCII-smuggling encoding), payload did not decode to printable text",
				})
			}
			tagRun = nil
			tagRunStartCol = -1
			_ = endCol
		}

		var invisibleRunCount int
		invisibleRunStartCol := -1

		flushInvisibleRun := func() {
			if invisibleRunCount == 0 {
				return
			}
			severity := SeverityLow
			if invisibleRunCount >= 3 {
				severity = SeverityMedium
			}
			findings = append(findings, Finding{
				File:     path,
				Line:     lineNum + 1,
				Column:   invisibleRunStartCol + 1,
				Category: CategoryInvisibleUnicode,
				Severity: severity,
				Snippet:  fmt.Sprintf("%d invisible character(s)", invisibleRunCount),
				Detail:   "run of invisible/zero-width Unicode characters embedded in visible text",
			})
			invisibleRunCount = 0
			invisibleRunStartCol = -1
		}

		for col, r := range runes {
			if isTagChar(r) {
				if tagRunStartCol == -1 {
					tagRunStartCol = col
				}
				tagRun = append(tagRun, r)
				continue
			}
			flushTagRun(col)

			if _, ok := invisibleRunes[r]; ok {
				if invisibleRunStartCol == -1 {
					invisibleRunStartCol = col
				}
				invisibleRunCount++
				continue
			}
			flushInvisibleRun()
		}
		flushTagRun(len(runes))
		flushInvisibleRun()
	}

	return findings
}

package scan

import (
	"fmt"
	"strings"
	"unicode"
)

// isCyrillic / isLatin classify individual letters by Unicode block.
// We only care about letters that could plausibly be confused with each
// other visually (the classic homoglyph attack), not the full alphabets.
func isCyrillic(r rune) bool {
	return r >= 0x0400 && r <= 0x04FF
}

func isLatin(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

// confusableCyrillic lists Cyrillic letters that are visually identical
// or near-identical to a Latin letter -- the ones actually used in
// homoglyph spoofing, as opposed to Cyrillic letters with no Latin
// look-alike (e.g. ж, ф, щ), which would just be false positives.
var confusableCyrillic = map[rune]rune{
	'а': 'a', 'А': 'A',
	'е': 'e', 'Е': 'E',
	'о': 'o', 'О': 'O',
	'р': 'p', 'Р': 'P',
	'с': 'c', 'С': 'C',
	'х': 'x', 'Х': 'X',
	'у': 'y', 'У': 'Y',
	'і': 'i', 'І': 'I',
	'ѕ': 's', 'Ѕ': 'S',
	'ј': 'j', 'Ј': 'J',
	'к': 'k', // Cyrillic ka can be drawn very close to Latin k in some fonts
	'В': 'B',
	'Н': 'H',
	'М': 'M',
	'Т': 'T',
}

// scanHomoglyphs looks for single "words" (runs of letters with no
// separating whitespace/punctuation) that mix Latin letters with
// visually-confusable Cyrillic letters -- e.g. "pа" where the 'а' is
// Cyrillic. This is a common technique to sneak a phrase past naive
// keyword filters while still reading identically to a human.
func scanHomoglyphs(path string, lines []string) []Finding {
	var findings []Finding

	for lineNum, line := range lines {
		runes := []rune(line)
		wordStart := -1
		hasLatin := false
		hasConfusableCyrillic := false

		flush := func(endCol int) {
			if wordStart == -1 {
				return
			}
			if hasLatin && hasConfusableCyrillic {
				word := string(runes[wordStart:endCol])
				findings = append(findings, Finding{
					File:     path,
					Line:     lineNum + 1,
					Column:   wordStart + 1,
					Category: CategoryHomoglyph,
					Severity: SeverityMedium,
					Snippet:  word,
					Detail:   fmt.Sprintf("word mixes Latin and visually-confusable Cyrillic letters: %q", word),
				})
			}
			wordStart = -1
			hasLatin = false
			hasConfusableCyrillic = false
		}

		for col, r := range runes {
			letter := isLatin(r) || isCyrillic(r)
			if letter {
				if wordStart == -1 {
					wordStart = col
				}
				if isLatin(r) {
					hasLatin = true
				}
				if _, ok := confusableCyrillic[r]; ok {
					hasConfusableCyrillic = true
				}
			} else {
				flush(col)
			}
		}
		flush(len(runes))
	}

	return findings
}

// looksLikeMixedScriptText is a lightweight helper other detectors can
// use if they want to flag a whole line as script-mixed without the
// per-word bookkeeping above. Currently unused by the CLI but kept as a
// small, independently testable building block.
func looksLikeMixedScriptText(s string) bool {
	seenLatin := false
	seenCyrillic := false
	for _, r := range s {
		if isLatin(r) {
			seenLatin = true
		}
		if unicode.Is(unicode.Cyrillic, r) {
			seenCyrillic = true
		}
	}
	return seenLatin && seenCyrillic && strings.TrimSpace(s) != ""
}

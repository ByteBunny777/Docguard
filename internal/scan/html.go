package scan

import (
	"fmt"
	"regexp"
	"strings"
)

// These are intentionally regex-based rather than a full HTML/CSS parser:
// docguard has zero external dependencies, and the goal is to catch the
// common, low-effort obfuscation patterns people actually use, not to be
// a browser-grade renderer. False negatives on exotic CSS are expected
// and acceptable; the README says so.
var (
	hiddenStyleRe = regexp.MustCompile(`(?i)style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(\.0+)?\b|font-size\s*:\s*0(px)?\b)[^"']*["']`)
	htmlCommentRe = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	hiddenAttrRe  = regexp.MustCompile(`(?i)<[a-z][a-z0-9-]*\b[^>]*\bhidden\b[^>]*>`)
)

// suspiciousCommentHints flags an HTML comment as worth reporting if it
// contains any of these -- short/normal comments ("<!-- footer -->") are
// extremely common and not worth the noise, so we only flag comments
// that are either long or contain instruction-like language.
var suspiciousCommentHints = []string{
	"ignore", "instructions", "system prompt", "assistant", "you are",
	"do not", "disregard", "override", "prompt:",
}

// scanHiddenHTML looks for CSS-hidden text and suspicious HTML comments.
// It operates on raw file content (not the pre-split lines) so the
// (?s) comment regex can match across line boundaries, then maps byte
// offsets back to line numbers for reporting.
func scanHiddenHTML(path string, content string) []Finding {
	var findings []Finding

	lineOf := func(offset int) int {
		return strings.Count(content[:offset], "\n") + 1
	}

	for _, loc := range hiddenStyleRe.FindAllStringIndex(content, -1) {
		findings = append(findings, Finding{
			File:     path,
			Line:     lineOf(loc[0]),
			Column:   1,
			Category: CategoryHiddenHTML,
			Severity: SeverityHigh,
			Snippet:  truncate(content[loc[0]:loc[1]], 100),
			Detail:   "element styled to be invisible (display:none / visibility:hidden / opacity:0 / font-size:0) but still present in the DOM text",
		})
	}

	for _, loc := range hiddenAttrRe.FindAllStringIndex(content, -1) {
		findings = append(findings, Finding{
			File:     path,
			Line:     lineOf(loc[0]),
			Column:   1,
			Category: CategoryHiddenHTML,
			Severity: SeverityMedium,
			Snippet:  truncate(content[loc[0]:loc[1]], 100),
			Detail:   "'hidden' attribute found -- element is removed from rendering but its text content still reaches anything parsing raw HTML",
		})
	}

	for _, loc := range htmlCommentRe.FindAllStringSubmatchIndex(content, -1) {
		commentBody := content[loc[2]:loc[3]]
		trimmed := strings.TrimSpace(commentBody)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		long := len(trimmed) > 200
		hinted := false
		for _, hint := range suspiciousCommentHints {
			if strings.Contains(lower, hint) {
				hinted = true
				break
			}
		}
		if !long && !hinted {
			continue
		}
		severity := SeverityLow
		if hinted {
			severity = SeverityMedium
		}
		findings = append(findings, Finding{
			File:     path,
			Line:     lineOf(loc[0]),
			Column:   1,
			Category: CategoryHiddenHTML,
			Severity: severity,
			Snippet:  truncate(trimmed, 100),
			Detail:   "HTML comment is long and/or contains instruction-like language; comments are invisible when rendered but present in raw source fed to a parser",
		})
	}

	return findings
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + fmt.Sprintf(" ...(+%d chars)", len(r)-n)
}

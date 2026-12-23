package report

import (
	"fmt"
	"html"
	"regexp"
	"strings"
)

// A small Markdown → HTML renderer for the finding reports an exported HTML
// document embeds. It covers what the reporter agent writes — headings,
// paragraphs, bullet and numbered lists, fenced code blocks, inline code and
// bold — and renders every character of the source as text: a report quotes
// target responses and payloads, and none of that may become markup.

var (
	mdHeading  = regexp.MustCompile(`^(#{1,6})\s+(.*)$`)
	mdBullet   = regexp.MustCompile(`^[-*+]\s+(.*)$`)
	mdOrdered  = regexp.MustCompile(`^\d+[.)]\s+(.*)$`)
	inlineCode = regexp.MustCompile("`([^`\n]+)`")
	boldText   = regexp.MustCompile(`\*\*([^*\n]+)\*\*`)
)

// MarkdownHTML renders src as HTML fragments.
func MarkdownHTML(src string) string {
	var b strings.Builder
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	list := "" // the open list element: "", "ul" or "ol"
	closeList := func() {
		if list != "" {
			fmt.Fprintf(&b, "</%s>\n", list)
			list = ""
		}
	}
	openList := func(kind string) {
		if list != kind {
			closeList()
			list = kind
			fmt.Fprintf(&b, "<%s>\n", kind)
		}
	}
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		switch {
		case strings.HasPrefix(trimmed, "```"):
			closeList()
			// The language word after the fence names a syntax; it is not content.
			b.WriteString("<pre><code>")
			for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "```"); i++ {
				b.WriteString(html.EscapeString(strings.TrimSuffix(lines[i], "\r")))
				b.WriteString("\n")
			}
			b.WriteString("</code></pre>\n")
		case mdHeading.MatchString(trimmed):
			closeList()
			m := mdHeading.FindStringSubmatch(trimmed)
			// Below the document's own two heading levels.
			level := min(len(m[1])+2, 6)
			fmt.Fprintf(&b, "<h%d>%s</h%d>\n", level, inlineHTML(m[2]), level)
		case mdBullet.MatchString(trimmed):
			openList("ul")
			fmt.Fprintf(&b, "<li>%s</li>\n", inlineHTML(mdBullet.FindStringSubmatch(trimmed)[1]))
		case mdOrdered.MatchString(trimmed):
			openList("ol")
			fmt.Fprintf(&b, "<li>%s</li>\n", inlineHTML(mdOrdered.FindStringSubmatch(trimmed)[1]))
		case trimmed == "":
			closeList()
		default:
			closeList()
			fmt.Fprintf(&b, "<p>%s</p>\n", inlineHTML(trimmed))
		}
	}
	closeList()
	return b.String()
}

// inlineHTML escapes text and then restores the two markups it carries.
func inlineHTML(s string) string {
	s = html.EscapeString(s)
	s = inlineCode.ReplaceAllString(s, "<code>$1</code>")
	return boldText.ReplaceAllString(s, "<strong>$1</strong>")
}

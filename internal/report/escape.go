package report

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Names, object keys and user agents in a log are chosen by whoever made the call, possibly
// the attacker. Every such value passes through here before it reaches a report.

// Escape makes control, line break and text direction characters visible instead of active.
func Escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
		}
	}
	return b.String()
}

var markdownEscaper = strings.NewReplacer("`", "'", "<", "&lt;", "|", `\|`, "](", `]\(`)

func escapeMarkdown(s string) string { return markdownEscaper.Replace(Escape(s)) }

// safef and mdf are fmt.Sprintf with every string argument escaped for the terminal or Markdown.
func safef(format string, args ...any) string {
	return fmt.Sprintf(format, escapeArgs(args, Escape)...)
}

func mdf(format string, args ...any) string {
	return fmt.Sprintf(format, escapeArgs(args, escapeMarkdown)...)
}

func escapeArgs(args []any, escape func(string) string) []any {
	out := make([]any, len(args))
	for i, a := range args {
		if s, ok := a.(string); ok {
			a = escape(s)
		}
		out[i] = a
	}
	return out
}

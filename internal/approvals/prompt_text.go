package approvals

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// promptText makes s safe to print on a terminal: control and format
// characters (bidi, zero-width) are shown as escapes instead of acting on the
// terminal or reordering the text.
func promptText(s string) string {
	return promptTextLines(s, false)
}

// promptTextLines is promptText that keeps line breaks when multiline is set,
// indenting continuation lines so they cannot pass for prompt lines.
func promptTextLines(s string, multiline bool) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' && multiline:
			b.WriteString("\n  ")
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// promptSubject returns the subject fields of a request in key order.
func promptSubject(req Request) [][2]string {
	var subject map[string]string
	switch value := req.Fields["subject"].(type) {
	case map[string]string:
		subject = value
	case map[string]any:
		subject = make(map[string]string, len(value))
		for key, item := range value {
			subject[key] = fmt.Sprint(item)
		}
	}
	out := make([][2]string, 0, len(subject))
	for _, key := range slices.Sorted(maps.Keys(subject)) {
		out = append(out, [2]string{key, subject[key]})
	}
	return out
}

// writePromptDetails prints what an approval is about for a terminal prompt.
func writePromptDetails(w io.Writer, req Request) {
	fmt.Fprintf(
		w,
		"Session: %s\nCommand: %s\nKind: %s\nTarget: %s\nRule: %s\nMessage: %s\n",
		promptText(req.SessionID),
		promptText(req.CommandID),
		promptText(req.Kind),
		promptText(req.Target),
		promptText(req.Rule),
		promptTextLines(req.Message, true),
	)
	if subject := promptSubject(req); len(subject) > 0 {
		fmt.Fprintln(w, "Subject:")
		for _, entry := range subject {
			fmt.Fprintf(w, "  %s: %s\n", promptText(entry[0]), promptText(entry[1]))
		}
	}
	if req.Origin != nil && req.Origin.SubagentID != "" {
		fmt.Fprintf(w, "Subagent: %s\n", promptText(req.Origin.SubagentID))
	}
}

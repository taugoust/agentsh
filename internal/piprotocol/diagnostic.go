package piprotocol

import (
	"regexp"
	"strings"
)

var (
	bearerPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	secretPattern = regexp.MustCompile(
		`(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|cookie|password|` +
			`passwd|secret)\b\s*[:=]\s*[^\s,;]+`,
	)
)

func sanitizeDiagnostic(message string) string {
	message = strings.TrimSpace(message)
	message = bearerPattern.ReplaceAllString(message, "Bearer [redacted]")
	message = secretPattern.ReplaceAllString(message, "$1=[redacted]")
	if len(message) <= 2000 {
		return message
	}
	return message[:1999] + "…"
}

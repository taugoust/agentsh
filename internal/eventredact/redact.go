// Package eventredact masks credentials in event fields before the event is
// stored or published. Policy matching runs on the raw command arguments
// before any event is built, so it is not affected.
package eventredact

import (
	"regexp"

	"github.com/agentsh/agentsh/pkg/types"
)

const redacted = "[REDACTED]"

var (
	// A whole header passed through git's -c, as in
	// git -c "http.extraheader=AUTHORIZATION: basic <b64>" push.
	extraHeaderValue = regexp.MustCompile(`(?i)(http\.extraheader=)[^"'\n]*`)
	// An Authorization header value. An auth scheme is kept so the event
	// still says which kind of credential was used.
	authorizationValue = regexp.MustCompile(
		`(?i)(authorization:\s*(?:(?:basic|bearer|token)\s+)?)[^\s"'&;,]+`,
	)
	// Known token formats: GitHub (ghp_, gho_, ghs_, ghu_, github_pat_),
	// GitLab (glpat-) and sk- style API keys.
	tokenValue = regexp.MustCompile(`\b(?:gh[pous]_|github_pat_|glpat-|sk-)[A-Za-z0-9_-]{16,}`)
)

func maskString(s string) string {
	s = extraHeaderValue.ReplaceAllString(s, "${1}"+redacted)
	s = authorizationValue.ReplaceAllString(s, "${1}"+redacted)
	return tokenValue.ReplaceAllString(s, redacted)
}

func maskValue(v any) any {
	switch x := v.(type) {
	case string:
		return maskString(x)
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = maskString(s)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = maskValue(e)
		}
		return out
	case map[string]any:
		return maskFields(x)
	default:
		return v
	}
}

func maskFields(fields map[string]any) map[string]any {
	if fields == nil {
		return nil
	}
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		out[k] = maskValue(v)
	}
	return out
}

// Event returns a copy of ev with credentials masked in Argv, PayloadCommand
// and Fields. The caller's slices and maps are not modified.
func Event(ev types.Event) types.Event {
	if len(ev.Argv) > 0 {
		argv := make([]string, len(ev.Argv))
		for i, arg := range ev.Argv {
			argv[i] = maskString(arg)
		}
		ev.Argv = argv
	}
	ev.PayloadCommand = maskString(ev.PayloadCommand)
	ev.Fields = maskFields(ev.Fields)
	return ev
}

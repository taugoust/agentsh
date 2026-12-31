// Package eventredact masks credentials in event fields before the event is
// stored or published. Policy matching runs on the raw command arguments
// before any event is built, so it is not affected.
package eventredact

import (
	"regexp"
	"strings"

	"github.com/agentsh/agentsh/pkg/types"
)

const redacted = "[REDACTED]"

var (
	// A whole header passed through git's -c, as in
	// git -c "http.extraheader=AUTHORIZATION: basic <b64>" push.
	extraHeaderValue = regexp.MustCompile(`(?i)(http\.extraheader=)[^"'\n]*`)
	// An Authorization header value. An auth scheme word is kept so the event
	// still says which kind of credential was used; everything after it is
	// masked, including the parts of a Digest header.
	authorizationValue = regexp.MustCompile(
		`(?i)(authorization:\s*(?:[a-z][a-z0-9-]*\s+)?)[^"'\n\r&;]+`,
	)
	// The password in URL userinfo, as in https://user:pass@host.
	urlPassword = regexp.MustCompile(`(://[^\s/:@"']+:)[^\s/@"']+@`)
	// The user:password argument of curl-style -u and --user, joined, split or
	// quoted, in a short option cluster such as -sku or -4u, with or without a
	// user. A quoted password, or a whole quoted user:password, may hold spaces.
	basicAuthFlag = regexp.MustCompile(
		`((?:^|\s)(?:-[a-zA-Z0-9#]*u\s*|--user[\s=]\s*))` +
			`(?:"[^"\n]*:[^"\n]*"|'[^'\n]*:[^'\n]*'|` +
			`[^\s:"']*:(?:"[^"]*"|'[^']*'|[^\s"']+))`,
	)
	// The value of --password=.
	passwordFlag = regexp.MustCompile(`(--password=)[^\s"']+`)
	// Known token formats: GitHub (ghp_, gho_, ghs_, ghu_, github_pat_),
	// GitLab (glpat-), sk- style API keys, Slack bot tokens (xox[abprs]-) and
	// AWS access key IDs (AKIA).
	tokenValue = regexp.MustCompile(
		`\b(?:gh[pous]_|github_pat_|glpat-|sk-)[A-Za-z0-9_-]{16,}|` +
			`\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAKIA[0-9A-Z]{16}\b`,
	)
)

func maskString(s string) string {
	s = extraHeaderValue.ReplaceAllString(s, "${1}"+redacted)
	s = authorizationValue.ReplaceAllString(s, "${1}"+redacted)
	s = urlPassword.ReplaceAllString(s, "${1}"+redacted+"@")
	s = basicAuthFlag.ReplaceAllString(s, "${1}"+redacted)
	s = passwordFlag.ReplaceAllString(s, "${1}"+redacted)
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

// takesUserArg reports whether arg is a flag whose next argument can be a
// user:password: --user, or a short option cluster ending in u such as -u or -sku.
func takesUserArg(arg string) bool {
	if arg == "--user" {
		return true
	}
	return len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.HasSuffix(arg, "u")
}

// Event returns a copy of ev with credentials masked in Argv, PayloadCommand
// and Fields. The caller's slices and maps are not modified.
func Event(ev types.Event) types.Event {
	if len(ev.Argv) > 0 {
		argv := make([]string, len(ev.Argv))
		for i, arg := range ev.Argv {
			argv[i] = maskString(arg)
			// The argument after a separate -u or --user is the credential when it
			// has the user:password shape. A file name such as sort -u file.txt is
			// left alone.
			if i > 0 && takesUserArg(ev.Argv[i-1]) && strings.Contains(ev.Argv[i], ":") {
				argv[i] = redacted
			}
		}
		ev.Argv = argv
	}
	ev.PayloadCommand = maskString(ev.PayloadCommand)
	ev.Fields = maskFields(ev.Fields)
	return ev
}

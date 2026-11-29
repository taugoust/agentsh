package policy

import (
	"errors"
	"strings"
	"text/template"
)

// maxRenderedMessageBytes caps rendered rule messages. Larger output falls
// back to the raw message.
const maxRenderedMessageBytes = 4096

// redactedMessageArgs replaces Args in messages for server-originated
// executions, whose argument values are treated as sensitive.
const redactedMessageArgs = "[REDACTED]"

// messageData is the data a rule message template can reference, for
// example "Agent wants to delete: {{.Path}}". Fields that do not apply to
// a check are left empty.
type messageData struct {
	// Path is the file, unix socket or registry path, or the HTTP service
	// request path.
	Path string
	// Operation is the file, socket or registry operation, or the HTTP
	// method for HTTP service rules.
	Operation string
	// Command is the executable being run.
	Command string
	// Args is the full command line, command included, joined with spaces.
	Args string
	// RemoteAddr is the destination domain if known, else its IP.
	RemoteAddr string
	// RemotePort is the destination port.
	RemotePort int
}

// commandMessageData builds template data for a command check. argv holds
// the full command line including argv[0].
func commandMessageData(
	command string,
	argv []string,
	provenance CommandProvenance,
) messageData {
	args := strings.Join(argv, " ")
	if provenance != CommandProvenanceNone {
		args = redactedMessageArgs
	}
	return messageData{Command: command, Args: args}
}

// parseMessageTemplate parses msg as a text/template. It returns nil when msg
// has no template actions or does not parse.
func parseMessageTemplate(msg string) *template.Template {
	if !strings.Contains(msg, "{{") {
		return nil
	}
	t, err := template.New("message").Parse(msg)
	if err != nil {
		return nil
	}
	return t
}

// registerMessage pre-parses a rule message so checks do not parse it on
// every call. Messages that fail to parse are stored as nil.
func (e *Engine) registerMessage(msg string) {
	if !strings.Contains(msg, "{{") {
		return
	}
	if e.messageTemplates == nil {
		e.messageTemplates = map[string]*template.Template{}
	}
	if _, ok := e.messageTemplates[msg]; ok {
		return
	}
	e.messageTemplates[msg] = parseMessageTemplate(msg)
}

// renderMessage fills a rule message template with request data. The raw
// message is returned if it has no template actions, does not parse, refers
// to an unknown field or renders too large.
func (e *Engine) renderMessage(msg string, data messageData) (out string) {
	if !strings.Contains(msg, "{{") {
		return msg
	}
	t, ok := e.messageTemplates[msg]
	if !ok {
		// Messages from outside the compiled rules, such as chain rules,
		// are parsed on demand.
		t = parseMessageTemplate(msg)
	}
	if t == nil {
		return msg
	}
	defer func() {
		if recover() != nil {
			out = msg
		}
	}()
	w := &limitedBuilder{limit: maxRenderedMessageBytes}
	if err := t.Execute(w, data); err != nil {
		return msg
	}
	return w.b.String()
}

var errMessageTooLong = errors.New("rendered message too long")

// limitedBuilder is a strings.Builder that fails once limit bytes are
// exceeded.
type limitedBuilder struct {
	b     strings.Builder
	limit int
}

func (w *limitedBuilder) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > w.limit {
		return 0, errMessageTooLong
	}
	return w.b.Write(p)
}

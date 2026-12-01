package piprotocol

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const finalEvent = `{"type":"message_end","message":{"role":"assistant",` +
	`"content":[{"type":"thinking","thinking":"hidden"},` +
	`{"type":"text","text":"final answer"}],"stopReason":"stop"}}` + "\n"

func TestReducerChunkingAndFinalization(t *testing.T) {
	stream := finalEvent + `{"type":"agent_settled"}`
	for _, chunkSize := range []int{1, 7, 4096} {
		r := NewReducer()
		for offset := 0; offset < len(stream); offset += chunkSize {
			end := min(offset+chunkSize, len(stream))
			if n, err := r.Write([]byte(stream[offset:end])); err != nil || n != end-offset {
				t.Fatalf("chunk %d: Write = %d, %v", chunkSize, n, err)
			}
		}
		want := Outcome{
			Final: "final answer", StopReason: "stop", Settled: true, Completed: true,
		}
		if got := r.Outcome(); !reflect.DeepEqual(got, want) {
			t.Fatalf("chunk %d: Outcome = %+v, want %+v", chunkSize, got, want)
		}
		_, _ = r.Write([]byte(`{"type":"compaction_end","aborted":true}` + "\n"))
		if got := r.Outcome(); !reflect.DeepEqual(got, want) {
			t.Fatalf("Write after Outcome changed result: %+v", got)
		}
	}
}

func TestReducerDiscardsProgressAndBoundsRelevantLines(t *testing.T) {
	r := NewReducer()
	_, _ = r.Write([]byte(finalEvent))
	_, _ = r.Write([]byte(`{"type":"agent_end","padding":"`))
	chunk := []byte(strings.Repeat("x", 8192))
	for range 1024 {
		_, _ = r.Write(chunk)
		if len(r.line) != 0 || !r.discardLine {
			t.Fatal("irrelevant aggregate event retained buffered bytes")
		}
	}
	_, _ = r.Write([]byte("\"}\n"))
	_, _ = r.Write([]byte(`{"type":"message_end","padding":"`))
	for range MaxRelevantLineBytes/len(chunk) + 1 {
		_, _ = r.Write(chunk)
		if len(r.line) > MaxRelevantLineBytes {
			t.Fatal("relevant line exceeded buffer limit")
		}
	}
	_, _ = r.Write([]byte("\"}\n" + `{"type":"agent_settled"}`))
	got := r.Outcome()
	if !got.Completed || got.Final != "final answer" || len(got.Diagnostics) != 1 {
		t.Fatalf("Outcome = %+v", got)
	}
	if d := got.Diagnostics[0]; d.Kind != "oversized_line" || d.Event != "message_end" {
		t.Fatalf("diagnostic = %+v", d)
	}
}

func TestReducerMalformedLinesAndBoundedDiagnostics(t *testing.T) {
	r := NewReducer()
	for range 12 {
		_, _ = r.Write([]byte(`{"type":"message_end",oops}` + "\n"))
	}
	_, _ = r.Write([]byte(strings.Repeat(" ", maxPiProtocolEventTypePrefixBytes)))
	if len(r.line) != 0 || !r.discardLine {
		t.Fatal("unrecognized line retained buffered prefix")
	}
	_, _ = r.Write([]byte("\n" + finalEvent + `{"type":"agent_settled"}`))
	got := r.Outcome()
	if !got.Completed || len(got.Diagnostics) != maxPiProtocolDiagnostics {
		t.Fatalf("Outcome = %+v", got)
	}
	if got.Diagnostics[0].Kind != "malformed_line" ||
		got.Diagnostics[len(got.Diagnostics)-1].Kind != "missing_event_type" {
		t.Fatalf("diagnostics = %+v", got.Diagnostics)
	}
	got.Diagnostics[0].Kind = "mutated"
	if r.Outcome().Diagnostics[0].Kind != "malformed_line" {
		t.Fatal("Outcome diagnostics alias reducer state")
	}
}

func TestReducerCompactionRecoveryAndSanitization(t *testing.T) {
	r := NewReducer()
	failure := map[string]any{
		"type": "compaction_end", "aborted": true, "willRetry": false,
		"errorMessage": " authorization=secret-value Bearer abc.def " +
			"api_key=another-secret " + strings.Repeat("x", 2200),
	}
	line, err := json.Marshal(failure)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r.Write(append(line, '\n'))
	got := r.Outcome()
	if got.FailureKind != "compaction" || got.Completed ||
		!strings.HasSuffix(got.ErrorMessage, "…") || len(got.ErrorMessage) != 2002 {
		t.Fatalf("Outcome = %+v", got)
	}
	for _, secret := range []string{"secret-value", "abc.def", "another-secret"} {
		if strings.Contains(got.ErrorMessage, secret) {
			t.Fatalf("credential leaked: %q", got.ErrorMessage)
		}
	}
	r = NewReducer()
	_, _ = r.Write(append(line, '\n'))
	_, _ = r.Write([]byte(finalEvent + `{"type":"agent_settled"}`))
	if got := r.Outcome(); !got.Completed || got.FailureKind != "" {
		t.Fatalf("recovered Outcome = %+v", got)
	}
}

func TestReducerClassifiesLifecycleFailures(t *testing.T) {
	for _, tc := range []struct {
		name, stream, kind, message string
	}{
		{"unsettled", finalEvent, "protocol", "before agent_settled"},
		{"no assistant", `{"type":"agent_settled"}`, "protocol", "completed assistant"},
		{
			"model error",
			`{"type":"message_end","message":{"role":"assistant",` +
				`"stopReason":"error","errorMessage":"password=top-secret"}}`,
			"model", "password=[redacted]",
		},
		{
			"tool use",
			`{"type":"message_end","message":{"role":"assistant",` +
				`"stopReason":"tool_use","content":"intermediate"}}` +
				"\n" + `{"type":"agent_settled"}`,
			"protocol", "tool-use",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewReducer()
			_, _ = r.Write([]byte(tc.stream))
			got := r.Outcome()
			if got.Completed || got.FailureKind != tc.kind ||
				!strings.Contains(got.ErrorMessage, tc.message) {
				t.Fatalf("Outcome = %+v", got)
			}
		})
	}
}

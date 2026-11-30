package api

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/commandtimeout"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

// swapApprovalRuleTimeoutPolicy requires approval for bash with an approve
// rule timeout, which sets the command's approval allowance.
func swapApprovalRuleTimeoutPolicy(t *testing.T, app *App, ruleTimeout time.Duration) {
	t.Helper()
	loaded, err := policy.LoadFromBytes([]byte(
		"version: 1\nname: background-allowance\ncommand_rules:\n" +
			"  - name: approve-bash\n    commands: [\"bash\"]\n    decision: approve\n" +
			"    timeout: " + ruleTimeout.String() + "\n" +
			"  - name: rest\n    commands: [\"*\"]\n    decision: allow\n",
	))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(loaded, true, true)
	if err != nil {
		t.Fatal(err)
	}
	app.SwapPolicy(engine)
}

type backgroundAllowanceResponse struct {
	status      int
	contentType string
	body        []byte
	err         error
}

// waitBackgroundApproval returns the first pending approval of sessionID and
// fails with the response if the request finished first.
func waitBackgroundApproval(
	t *testing.T,
	mgr *approvals.Manager,
	sessionID string,
	responses <-chan backgroundAllowanceResponse,
) approvals.Request {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		if pending := mgr.ListPendingForSession(sessionID); len(pending) > 0 {
			return pending[0]
		}
		select {
		case got := <-responses:
			t.Fatalf("exec_bash finished before requesting approval: %d %v %s",
				got.status, got.err, got.body)
		case <-deadline:
			t.Fatal("approval was not requested")
		case <-time.After(time.Millisecond):
		}
	}
}

// finalExecBashResult returns the tool result of a buffered or streamed
// exec_bash response, and the done event when the response streamed.
func finalExecBashResult(
	t *testing.T,
	got backgroundAllowanceResponse,
) (result map[string]any, events []map[string]any) {
	t.Helper()
	if got.contentType != "application/x-ndjson" {
		return resultMap(t, decodeToolResponse(t, got.body)), nil
	}
	for _, line := range strings.Split(strings.TrimSpace(string(got.body)), "\n") {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("stream line %q: %v", line, err)
		}
		events = append(events, event)
	}
	done := events[len(events)-1]
	result, _ = done["result"].(map[string]any)
	if done["event"] != "done" || result == nil {
		t.Fatalf("stream did not end with a done result: %#v", events)
	}
	return result, events
}

// A background streamed exec_bash command whose policy approval waits longer
// than its command timeout still runs its full timeout: the wait is charged to
// the command's approval allowance (#9). Without an allowance the same wait
// uses up the deadline and the command ends with the command timeout outcome.
// The pending approval is listed for the parent session with an origin naming
// the background command, so the parent Pi's approval relay sees it.
func TestBackgroundExec_ApprovalWaitUsesCommandAllowance(t *testing.T) {
	const (
		commandTimeout = 300 * time.Millisecond
		ruleTimeout    = 3 * time.Second
		approvalWait   = 2 * commandTimeout
	)
	// A plain command: opaque shell scripts are denied without execve
	// enforcement before any approval is raised.
	command := "printf approved"
	for _, tc := range []struct {
		name      string
		allowance bool
	}{
		{name: "allowance", allowance: true},
		{name: "no_allowance", allowance: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBackgroundExecFixture(t)
			// approvals.timeout is shorter than the wait; the approve rule
			// timeout is what makes the allowance cover it.
			f.app.approvals = approvals.New("api", 100*time.Millisecond, nil)
			f.app.approvals.SetOriginResolver(f.app.resolveApprovalOrigin)
			f.app.approvals.SetCommandTimeoutLookup(f.app.commandTimeoutExtension)
			swapApprovalRuleTimeoutPolicy(t, f.app, ruleTimeout)

			responses := make(chan backgroundAllowanceResponse, 1)
			go func() {
				resp, err := f.send(t.Context(), map[string]any{
					"command": command, "stream": true, "background": true,
					"request_id": backgroundRequestA,
					"timeout_ms": commandTimeout.Milliseconds(),
					"actor": map[string]any{
						"kind": "tool", "label": "Pi bash tool", "tool_call_id": "call-bg",
					},
				})
				if err != nil {
					responses <- backgroundAllowanceResponse{err: err}
					return
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				responses <- backgroundAllowanceResponse{
					status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"),
					body: body, err: err,
				}
			}()

			pending := waitBackgroundApproval(t, f.app.approvals, f.sess.ID, responses)
			if listed := f.app.approvals.ListPendingForSession(f.sess.ID); len(listed) != 1 ||
				listed[0].ID != pending.ID {
				t.Fatalf("pending approvals for the parent session = %#v", listed)
			}
			origin := pending.Origin
			if pending.Kind != "command" || origin == nil {
				t.Fatalf("background command approval = %#v", pending)
			}
			if origin.CommandID != pending.CommandID || origin.Command != "bash" ||
				!reflect.DeepEqual(origin.Args, []string{"-c", command}) ||
				origin.SubagentID != "" || origin.ToolCallID != "call-bg" {
				t.Fatalf("background approval origin = %#v", origin)
			}

			allowance := f.app.commandAllowances.get(f.sess.ID, pending.CommandID)
			if allowance == nil {
				t.Fatal("background command has no approval allowance")
			}
			if !tc.allowance {
				// Approvals cannot be enabled with a zero allowance through
				// configuration, so remove it from the tracked command.
				allowance.mu.Lock()
				allowance.limit = 0
				allowance.mu.Unlock()
			}

			// Hold the approval past the command timeout.
			select {
			case got := <-responses:
				t.Fatalf("exec_bash finished before approval: %d %s", got.status, got.body)
			case <-time.After(approvalWait):
			}
			if !f.app.approvals.Resolve(pending.ID, true, "ok") {
				t.Fatal("approval was no longer pending")
			}

			var got backgroundAllowanceResponse
			select {
			case got = <-responses:
			case <-time.After(10 * time.Second):
				t.Fatal("exec_bash response did not arrive")
			}
			if got.err != nil {
				t.Fatal(got.err)
			}
			result, events := finalExecBashResult(t, got)
			waitForActiveExecutions(t, f.sess, 0)
			if f.app.commandAllowances.get(f.sess.ID, pending.CommandID) != nil {
				t.Fatal("approval allowance was not released after the command finished")
			}

			if !tc.allowance {
				// The wait used up the deadline before the process could start,
				// so this is normally the buffered 408. Should the process win
				// the race to start, the stream's done reports the same timeout.
				ok := got.status == http.StatusRequestTimeout
				if events != nil {
					ok = events[len(events)-1]["ok"] == false
				}
				outcome, _ := result["outcome"].(map[string]any)
				stdout, _ := result["stdout"].(string)
				if !ok ||
					result["termination_reason"] != types.TerminationReasonCommandTimeout ||
					result["error_code"] != "E_COMMAND_TIMEOUT" ||
					outcomeCode(result) != "E_COMMAND_TIMEOUT" ||
					outcome["failure_kind"] != string(types.ExecFailureCommandTimeout) ||
					strings.Contains(stdout, "approved") {
					t.Fatalf("status %d body = %s, want command timeout", got.status, got.body)
				}
				return
			}

			if got.status != http.StatusOK || events == nil {
				t.Fatalf("status = %d type = %q body = %s",
					got.status, got.contentType, got.body)
			}
			start, done := events[0], events[len(events)-1]
			if start["event"] != "start" || start["background"] != true ||
				start["request_id"] != backgroundRequestA ||
				start["command_id"] != pending.CommandID {
				t.Fatalf("start = %#v, approval command %q", start, pending.CommandID)
			}
			if done["ok"] != true || result["exit_code"] != float64(0) ||
				result["stdout"] != "approved" || result["termination_reason"] != nil {
				t.Fatalf("done = %#v", done)
			}
			wantExtension := float64(commandtimeout.CeilMilliseconds(ruleTimeout))
			for name, metadata := range map[string]any{
				"start": start["command_timeout"],
				"done":  result["command_timeout"],
			} {
				timeout, _ := metadata.(map[string]any)
				if timeout["effective_ms"] != float64(commandTimeout.Milliseconds()) ||
					timeout["approval_extension_ms"] != wantExtension {
					t.Fatalf("%s command_timeout = %#v", name, metadata)
				}
			}
		})
	}
}

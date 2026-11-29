package detachedtransport

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
)

func TestApprovalRecordCarriesOrigin(t *testing.T) {
	identity := Identity{SessionID: "session-one", Generation: 1, IncarnationID: "incarnation-one"}
	origin := &approvals.Origin{
		CommandID: "cmd-1",
		Command:   "bash",
		Args:      []string{"-c", "make"},
		Cwd:       "/work/tree",
		PID:       42,
		Processes: []approvals.OriginProcess{
			{PID: 42, PPID: 41, Comm: "make", Args: []string{"make"}},
		},
		Actor: map[string]any{
			"kind":           "subagent",
			"subagent_id":    "sub-1",
			"subagent_depth": 1,
		},
		SubagentID: "sub-1",
	}
	record, err := NewApprovalRequest(1, approvals.Request{
		ID:        "approval-one",
		SessionID: identity.SessionID,
		Kind:      "command",
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Minute),
		Origin:    origin,
	})
	if err != nil {
		t.Fatal(err)
	}
	response := ExchangeResponse{
		Version:  Version,
		Identity: identity,
		Cursor:   1,
		Records:  []Record{record},
		Pending:  []approvals.Request{*record.Approval},
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ExchangeResponse
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Validate(identity, 0, 0, 0, false); err != nil {
		t.Fatalf("decoded exchange failed validation: %v", err)
	}
	if err := decoded.Records[0].Validate(); err != nil {
		t.Fatalf("decoded record failed digest validation: %v", err)
	}
	for name, got := range map[string]*approvals.Origin{
		"record":  decoded.Records[0].Approval.Origin,
		"pending": decoded.Pending[0].Origin,
	} {
		if got == nil {
			t.Fatalf("%s origin was dropped", name)
		}
		if got.PID != origin.PID || got.Cwd != origin.Cwd || got.SubagentID != "sub-1" ||
			!reflect.DeepEqual(got.Processes, origin.Processes) ||
			got.Actor["subagent_id"] != "sub-1" {
			t.Fatalf("%s origin = %#v", name, got)
		}
	}
}

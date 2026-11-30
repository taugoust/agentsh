package detachedtransport

import (
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
)

func approvalOfSize(id string, escapedBytes int) approvals.Request {
	now := time.Now().UTC()
	return approvals.Request{
		ID: id, SessionID: "session", Kind: "command", CreatedAt: now,
		ExpiresAt: now.Add(time.Minute),
		// "<" is written as \u003c, six bytes on the wire.
		Message: strings.Repeat("<", escapedBytes/6),
	}
}

func TestRecordsLargerThanTheLimitAreRefused(t *testing.T) {
	if _, err := NewApprovalRequest(1, approvalOfSize("ok", MaxRecordBytes-4096)); err != nil {
		t.Fatalf("record under the limit refused: %v", err)
	}
	if _, err := NewApprovalRequest(1, approvalOfSize("big", MaxRecordBytes)); err == nil {
		t.Fatal("record over the limit accepted")
	}
	journal := NewJournal(8)
	identity := Identity{SessionID: "session", Generation: 1, IncarnationID: "i"}
	if _, err := journal.AppendApproval(
		identity,
		approvalOfSize("big", 2*MaxRecordBytes),
	); err == nil {
		t.Fatal("journal accepted an oversize approval")
	}
	if journal.HighWater(identity) != 0 {
		t.Fatal("oversize approval consumed a sequence")
	}
	resolution, err := NewApprovalResolution(1, "a", approvals.Resolution{
		Reason: strings.Repeat("é", MaxRecordBytes), At: time.Now().UTC(),
	})
	if err != nil || len(resolution.Resolution.Reason) > MaxReasonBytes ||
		!strings.HasSuffix(resolution.Resolution.Reason, "...") {
		t.Fatalf("long reason resolution = %v, %d bytes", err,
			len(resolution.Resolution.Reason))
	}
	if err := resolution.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestBudgetRecordsAlwaysAdvances(t *testing.T) {
	var records []Record
	for sequence := uint64(1); sequence <= 20; sequence++ {
		record, err := NewApprovalRequest(
			sequence,
			approvalOfSize(strings.Repeat("a", int(sequence)), MaxRecordBytes-4096),
		)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	if got := BudgetRecords(records, 1); len(got) != 1 {
		t.Fatalf("tiny budget kept %d records, want 1", len(got))
	}
	got := BudgetRecords(records, ResponseBudgetBytes-PendingBudgetBytes)
	total := 0
	for _, record := range got {
		total += EncodedSize(record)
	}
	if len(got) < 2 || total > ResponseBudgetBytes-PendingBudgetBytes {
		t.Fatalf("budget kept %d records of %d bytes", len(got), total)
	}

	journal := NewJournal(32)
	identity := Identity{SessionID: "session", Generation: 1, IncarnationID: "i"}
	for _, record := range records {
		if _, err := journal.Put(identity, record); err != nil {
			t.Fatal(err)
		}
	}
	if got := journal.SinceBudget(identity, 0, 256, "", 1); len(got) != 1 ||
		got[0].Sequence != 1 {
		t.Fatalf("tiny journal budget returned %d records", len(got))
	}
	budgeted := journal.SinceBudget(identity, 5, 256, "", 3*MaxRecordBytes)
	if len(budgeted) < 2 || len(budgeted) > 3 || budgeted[0].Sequence != 6 {
		t.Fatalf("journal budget returned %d records", len(budgeted))
	}
	if got := journal.Since(identity, 0, 256, ""); len(got) != len(records) {
		t.Fatalf("unbounded Since returned %d records", len(got))
	}

	pending := []approvals.Request{
		approvalOfSize("p1", 300<<10), approvalOfSize("p2", 300<<10),
		approvalOfSize("p3", 100<<10),
	}
	kept, size := BudgetPending(pending, PendingBudgetBytes)
	if len(kept) != 2 || kept[0].ID != "p1" || kept[1].ID != "p3" || size > PendingBudgetBytes {
		t.Fatalf("pending budget kept %d (%d bytes)", len(kept), size)
	}
}

func TestResolutionInboxSkipsRejectedResolutions(t *testing.T) {
	identity := Identity{SessionID: "session", Generation: 3, IncarnationID: "incarnation"}
	inbox := NewResolutionInbox(8)
	var records []Record
	for sequence := uint64(1); sequence <= 3; sequence++ {
		record, err := NewApprovalResolution(sequence, "approval-"+string(rune('0'+sequence)),
			approvals.Resolution{
				Approved: true, Scope: approvals.ScopeSession, At: time.Now().UTC(),
			})
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	var applied []string
	resolve := func(record Record) ResolveResult {
		if record.ID == "approval-1" {
			return ResolveRejected
		}
		applied = append(applied, record.ID)
		return ResolveApplied
	}
	ack, err := inbox.Apply(identity, 0, records, resolve)
	if err != nil || ack != 3 {
		t.Fatalf("apply ack=%d err=%v", ack, err)
	}
	if len(applied) != 2 || applied[0] != "approval-2" || applied[1] != "approval-3" {
		t.Fatalf("applied = %v", applied)
	}
	// The rejected record is consumed: replay neither errors nor reapplies it.
	if ack, err := inbox.Apply(identity, 0, records, resolve); err != nil || ack != 3 {
		t.Fatalf("replay ack=%d err=%v", ack, err)
	}
	if len(applied) != 2 {
		t.Fatalf("replay reapplied: %v", applied)
	}
}

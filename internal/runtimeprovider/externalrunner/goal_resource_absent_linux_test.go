//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentsh/agentsh/internal/goalresource"
)

const absentTestSession = "session-e67e920a-0000-4000-8000-000000000001"

// unstartedGoalRecord builds a Goal record whose session reservation failed
// before its creator ran. Nothing it names exists on disk or in systemd.
func unstartedGoalRecord(t *testing.T, extra ...goalresource.Entry) goalresource.Record {
	t.Helper()
	root := t.TempDir()
	session := map[string]any{
		"session_id":        absentTestSession,
		"provider_kind":     "local",
		"unit_name":         "agentsh-session-e67e920a.service",
		"state_path":        filepath.Join(root, "state", absentTestSession),
		"supervisor_socket": filepath.Join(root, "run", "supervisor.sock"),
	}
	record := goalresource.Record{
		SchemaVersion: goalresource.SchemaVersion,
		Kind:          goalresource.RecordKind,
		OwnerUID:      uint32(os.Getuid()),
		OwnerBootID:   "boot-absent",
		SessionID:     absentTestSession,
	}
	record.Resources = append(
		[]goalresource.Entry{
			{
				Sequence: 1,
				Kind:     "session",
				Key:      absentTestSession,
				Resource: mustAbsentJSON(t, session),
			},
		},
		extra...,
	)
	for i := range record.Resources {
		record.Resources[i].Sequence = uint64(i + 1)
	}
	return record
}

func mustAbsentJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func notFoundUserUnit(_ context.Context, kind, _ string) (unitObservation, error) {
	manager := "system"
	if kind == "session" {
		manager = "user"
	}
	return unitObservation{
		manager: manager, loadState: "not-found", activeState: "inactive", job: "0",
	}, nil
}

func TestUnstartedSessionReservationIsReportedAbsent(t *testing.T) {
	record := unstartedGoalRecord(t)
	probe, err := probeGoalResourcesWithUnitQuery(
		t.Context(), record, "record-sha", record.OwnerBootID, notFoundUserUnit,
	)
	if err != nil {
		t.Fatalf("never-created session was not proven absent: %v", err)
	}
	if len(probe.Checks) != 1 || !probe.Checks[0].Absent || probe.Checks[0].Kind != "session" {
		t.Fatalf("probe checks = %+v, want one absent session check", probe.Checks)
	}
	if probe.Checks[0].Evidence["creator_completion"] != "missing" {
		t.Fatalf("evidence = %+v", probe.Checks[0].Evidence)
	}

	report := reportGoalResourcesWithUnitQuery(
		t.Context(), record, "record-sha", record.OwnerBootID, notFoundUserUnit,
	)
	if len(report.Entries) != 1 || report.Entries[0].Status != "gone" {
		t.Fatalf("report entries = %+v, want gone", report.Entries)
	}
}

func TestUnstartedRelayReservationIsReportedAbsentWithItsSession(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "relay.sock")
	relay := goalresource.Entry{
		Sequence: 2, Kind: "relay", Key: socket,
		Resource: mustAbsentJSON(t, map[string]any{
			"session_id": absentTestSession, "socket_path": socket,
		}),
	}
	record := unstartedGoalRecord(t, relay)
	probe, err := probeGoalResourcesWithUnitQuery(
		t.Context(), record, "record-sha", record.OwnerBootID, notFoundUserUnit,
	)
	if err != nil {
		t.Fatalf("never-created relay was not proven absent: %v", err)
	}
	if len(probe.Checks) != 2 || !probe.Checks[1].Absent {
		t.Fatalf("probe checks = %+v, want absent session and relay", probe.Checks)
	}
}

func TestUnstartedReservationStaysFailClosed(t *testing.T) {
	activeUnit := func(_ context.Context, kind, _ string) (unitObservation, error) {
		observation, _ := notFoundUserUnit(context.Background(), kind, "")
		observation.loadState = "loaded"
		observation.activeState = "active"
		observation.mainPID = 4242
		return observation, nil
	}
	unreadableUnit := func(context.Context, string, string) (unitObservation, error) {
		return unitObservation{}, os.ErrPermission
	}
	vmRow := goalresource.Entry{
		Sequence: 2, Kind: "vm_launch", Key: absentTestSession + "/nonce",
		Resource: mustAbsentJSON(t, map[string]any{
			"session_id": absentTestSession, "launch_nonce": "nonce",
		}),
	}
	helper := goalresource.Entry{
		Sequence: 2, Kind: "helper", Key: "lease",
		Resource: mustAbsentJSON(t, map[string]any{
			"lease_id": "lease", "session_id": absentTestSession,
		}),
	}
	cases := []struct {
		name          string
		record        func(*testing.T) goalresource.Record
		query         unitQuery
		sessionProven bool
	}{
		{
			name: "state path exists",
			record: func(t *testing.T) goalresource.Record {
				record := unstartedGoalRecord(t)
				var session map[string]any
				if err := json.Unmarshal(record.Resources[0].Resource, &session); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(session["state_path"].(string), 0o700); err != nil {
					t.Fatal(err)
				}
				return record
			},
			query: notFoundUserUnit,
		},
		{
			name:   "unit still active",
			record: func(t *testing.T) goalresource.Record { return unstartedGoalRecord(t) },
			query:  activeUnit,
		},
		{
			name:   "unit unreadable",
			record: func(t *testing.T) goalresource.Record { return unstartedGoalRecord(t) },
			query:  unreadableUnit,
		},
		{
			name: "VM row names the session",
			record: func(t *testing.T) goalresource.Record {
				return unstartedGoalRecord(t, vmRow)
			},
			query: notFoundUserUnit,
		},
		{
			name: "helper reservation is not proven",
			record: func(t *testing.T) goalresource.Record {
				return unstartedGoalRecord(t, helper)
			},
			query:         notFoundUserUnit,
			sessionProven: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := tc.record(t)
			if _, err := probeGoalResourcesWithUnitQuery(
				t.Context(), record, "record-sha", record.OwnerBootID, tc.query,
			); err == nil {
				t.Fatal("probe emitted an absence certificate for an unproven reservation")
			}
			report := reportGoalResourcesWithUnitQuery(
				t.Context(), record, "record-sha", record.OwnerBootID, tc.query,
			)
			for _, entry := range report.Entries {
				if entry.Kind == "session" && (entry.Status == "gone") != tc.sessionProven {
					t.Fatalf(
						"report session status = %q, want proven=%v",
						entry.Status,
						tc.sessionProven,
					)
				}
				if entry.Kind != "session" && entry.Status == "gone" {
					t.Fatalf("report marked unproven %s gone: %+v", entry.Kind, entry)
				}
			}
		})
	}
}

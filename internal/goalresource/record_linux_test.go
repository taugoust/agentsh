//go:build linux

package goalresource

import (
	"encoding/json"
	"testing"
)

func TestResourceValidationRequiresExactFieldsAndDerivedKey(t *testing.T) {
	tests := []struct {
		name    string
		kind    string
		payload string
		key     string
		wantErr bool
	}{
		{
			"CID",
			"cid",
			`{"session_id":"session-11111111-1111-4111-8111-111111111111","cid":41000,` +
				`"lease_path":"/state/cid.json","lease_root":"/state/cids",` +
				`"holder_nonce":"` +
				`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",` +
				`"launch_nonce":"` +
				`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`,
			"session-11111111-1111-4111-8111-111111111111/41000/" +
				"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			false,
		},
		{
			"unknown field",
			"relay",
			`{"socket_path":"/run/relay.sock","caller_witness":true}`,
			"",
			true,
		},
		{"relative path", "relay", `{"socket_path":"run/relay.sock"}`, "", true},
		{
			"session mismatch",
			"session",
			`{"session_id":"session-22222222-2222-4222-8222-222222222222",` +
				`"state_path":"/state/session","provider_kind":"local",` +
				`"unit_name":"agentsh-session.service",` +
				`"supervisor_socket":"/state/session/supervisor.sock"}`,
			"",
			true,
		},
	}
	const sessionID = "session-11111111-1111-4111-8111-111111111111"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key, normalized, err := validateResource(
				test.kind,
				json.RawMessage(test.payload),
				sessionID,
			)
			if test.wantErr {
				if err == nil {
					t.Fatal("invalid resource was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if key != test.key {
				t.Fatalf("derived key = %q, want %q", key, test.key)
			}
			if len(normalized) == 0 {
				t.Fatal("normalized payload is empty")
			}
		})
	}
}

func TestSessionProviderKindBindsUnitAndSocketSemantics(t *testing.T) {
	const sessionID = "session-11111111-1111-4111-8111-111111111111"
	statePath := "/sessions/" + sessionID
	localSocket := statePath + "/supervisor.sock"
	externalSocket := "/tmp/agentsh-relay-1000/0123456789abcdef0123456789abcdef.sock"
	makeRecord := func(providerKind, unitName, socket string) Record {
		payload, err := json.Marshal(map[string]any{
			"session_id": sessionID, "state_path": statePath, "provider_kind": providerKind,
			"unit_name": unitName, "supervisor_socket": socket,
		})
		if err != nil {
			t.Fatal(err)
		}
		return Record{
			SessionID: sessionID,
			Resources: []Entry{{Kind: "session", Key: sessionID, Resource: payload}},
		}
	}
	for _, tc := range []struct {
		name, providerKind, unitName, socket, expectedSocket string
		wantErr                                              bool
	}{
		{
			name: "external hashed relay with no unit", providerKind: "external", unitName: "",
			socket: externalSocket, expectedSocket: externalSocket,
		},
		{
			name: "local user unit and local socket", providerKind: "local",
			unitName: "agentsh-supervisor-session-11111111.service",
			socket:   localSocket, expectedSocket: localSocket,
		},
		{
			name: "wrong provider kind", providerKind: "local", unitName: "",
			socket: externalSocket, expectedSocket: externalSocket, wantErr: true,
		},
		{
			name: "external unit alias", providerKind: "external",
			unitName: "agentsh-supervisor-session-11111111.service",
			socket:   externalSocket, expectedSocket: externalSocket, wantErr: true,
		},
		{
			name: "wrong external socket", providerKind: "external", unitName: "",
			socket: localSocket, expectedSocket: externalSocket, wantErr: true,
		},
		{
			name: "local empty unit", providerKind: "local", unitName: "",
			socket: localSocket, expectedSocket: localSocket, wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := RequireSessionReservation(
				makeRecord(tc.providerKind, tc.unitName, tc.socket),
				sessionID,
				statePath,
				tc.providerKind,
				tc.expectedSocket,
			)
			if tc.wantErr && err == nil {
				t.Fatal("mismatched provider/unit/socket was accepted")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("valid session reservation refused: %v", err)
			}
		})
	}
	if _, _, err := validateResource(
		"session",
		json.RawMessage(
			`{"session_id":"`+sessionID+`","state_path":"`+statePath+`",`+
				`"provider_kind":"external","unit_name":"agentsh.service",`+
				`"supervisor_socket":"`+externalSocket+`"}`,
		),
		sessionID,
	); err == nil {
		t.Fatal("external resource accepted nonempty unit_name")
	}
	if _, _, err := validateResource(
		"session",
		json.RawMessage(
			`{"session_id":"`+sessionID+`","state_path":"`+statePath+`",`+
				`"provider_kind":"local","unit_name":"",`+
				`"supervisor_socket":"`+localSocket+`"}`,
		),
		sessionID,
	); err == nil {
		t.Fatal("local resource accepted empty unit_name")
	}
}

func TestCanonicalJSONSortsKeysWithoutHTMLEscaping(t *testing.T) {
	got, err := canonicalJSONChecked(map[string]any{"z": "<x>", "a": json.Number("1")})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"a":1,"z":"<x>"}` {
		t.Fatalf("canonical JSON = %s", got)
	}
}

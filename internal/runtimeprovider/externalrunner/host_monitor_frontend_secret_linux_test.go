//go:build linux

package externalrunner

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func TestHostMonitorWorkspaceVolumeRequestRetainsHostAuthorityBindings(t *testing.T) {
	for _, schema := range []string{ProfileSchemaV2, ProfileSchemaV3} {
		t.Run(schema, func(t *testing.T) {
			stateDir, request, _, manifest := prepareHostMonitorFixtureForSchema(t, schema)
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			runtime := &guestcontrol.HostSubagentRuntime{
				Command: executable, Args: []string{"--fixed"}, TaskMode: "arg",
				Protocol: "pi-json", MaxDepth: 1,
				AgentDir: filepath.Join(stateDir, "pi-home", "pi-agent"),
			}
			request.HostSubagents = runtime
			data, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			var decoded HostMonitorRequest
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if err := decoded.Validate(stateDir); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(decoded.HostSubagents, runtime) || decoded.InputArtifact == nil ||
				decoded.InputArtifact.ArtifactID != request.InputArtifact.ArtifactID ||
				decoded.InputArtifact.SHA256 != request.InputArtifact.SHA256 {
				t.Fatal("bundle identity or host runtime binding changed during strict decoding")
			}
			if _, err := os.Stat(runtime.AgentDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("request validation created planned lifecycle auth root")
			}
			if runtime.Validate() == nil {
				t.Fatal("planned missing root passed child launch validation")
			}
			handshake := testHostHandshake(manifest)
			if err := handshake.Validate(manifest); err != nil {
				t.Fatalf("guest handshake fixture differs from current protocol contract: %v", err)
			}
			secret := HostMonitorGuestSecret{
				SchemaVersion: HostMonitorSchemaVersionV1, MonitorID: decoded.MonitorID,
				SessionID: decoded.SessionID, Generation: decoded.ExpectedGuestGeneration,
				IncarnationID: handshake.IncarnationID,
				EventToken:    strings.Repeat("8", 64), GuestEventToken: handshake.EventToken,
			}
			if err := secret.Validate(decoded); err != nil {
				t.Fatal(err)
			}
			runtime.AgentDir = filepath.Join(stateDir, "foreign", "pi-home", "pi-agent")
			decoded.HostSubagents = runtime
			if decoded.Validate(stateDir) == nil {
				t.Fatal("request accepted a foreign missing lifecycle auth root")
			}
		})
	}
}

func TestHostMonitorSecretRejectsGuestFrontendAuthorityReuse(t *testing.T) {
	request := HostMonitorRequest{
		MonitorID: strings.Repeat("3", 64), SessionID: "session-fixture",
		ExpectedGuestGeneration: 1,
	}
	first, err := newProviderSecret()
	if err != nil {
		t.Fatal(err)
	}
	second, err := newProviderSecret()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("runtime incarnations reused host frontend credential")
	}
	secret := HostMonitorGuestSecret{
		SchemaVersion: HostMonitorSchemaVersionV1, MonitorID: request.MonitorID,
		SessionID: request.SessionID, Generation: 1,
		IncarnationID: "11111111-2222-4333-8444-555555555555",
		EventToken:    first, GuestEventToken: strings.Repeat("7", 64),
	}
	if err := secret.Validate(request); err != nil {
		t.Fatal(err)
	}
	secret.EventToken = secret.GuestEventToken
	if secret.Validate(request) == nil {
		t.Fatal("guest authority accepted as host frontend secret")
	}
	secret.EventToken, secret.GuestEventToken = first, ""
	if secret.Validate(request) == nil {
		t.Fatal("legacy guest-only secret accepted without separation")
	}
}

package guestcontrol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

type remoteResultTestHandler struct {
	*fakeHandler
	stored chan RemoteSubagentResultRequest
}

func (h *remoteResultTestHandler) StoreRemoteSubagentResult(
	_ context.Context, request RemoteSubagentResultRequest,
) (RemoteSubagentStoredResult, error) {
	h.stored <- request
	complete := true
	return RemoteSubagentStoredResult{
		FullResultPath: "/workspace/.agentsh/output/result.md", FinalTruncated: true,
		FinalTotalBytes: int64(len(request.Final)), FinalInlineBytes: request.ThresholdBytes,
		ArtifactBytes: int64(len(request.Final)), ArtifactComplete: &complete,
	}, nil
}

func remoteResultFixture(t *testing.T) (*Client, *remoteResultTestHandler) {
	t.Helper()
	manifest := testManifest(t.TempDir())
	handler := &remoteResultTestHandler{
		fakeHandler: &fakeHandler{handshake: testHandshake(manifest)},
		stored:      make(chan RemoteSubagentResultRequest, 1),
	}
	dial := func(context.Context, uint32, uint32) (controlConn, error) {
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = handleConnection(context.Background(), server, manifest, handler)
		}()
		return client, nil
	}
	client, err := newClient(manifest, dial, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return client, handler
}

func remoteResultRequest() RemoteSubagentResultRequest {
	return RemoteSubagentResultRequest{
		Capability: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		Final:      "result", Protocol: "pi-json", ProtocolSettled: true,
		ModelStopReason: "stop", ThresholdBytes: 32,
	}
}

func TestRemoteSubagentResultBinaryLargeRoundTrip(t *testing.T) {
	client, handler := remoteResultFixture(t)
	request := remoteResultRequest()
	request.Final = strings.Repeat("x", MaxRemoteSubagentFinalBytes)
	stored, err := client.StoreRemoteSubagentResult(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	got := <-handler.stored
	if got != request || stored.FinalTotalBytes != MaxRemoteSubagentFinalBytes ||
		stored.ArtifactComplete == nil || !*stored.ArtifactComplete || !stored.FinalTruncated {
		t.Fatal("binary final or artifact metadata changed in transit")
	}
	frame := client.newRequest("store_remote_subagent_result")
	frame.RemoteSubagentResult = &RemoteSubagentResultTransfer{
		RemoteSubagentResultRequest: request, Size: int64(len(request.Final)),
		SHA256: "sha256:" + strings.Repeat("0", 64),
	}
	encoded, err := json.Marshal(frame)
	if err != nil || len(encoded) >= MaxMessageBytes ||
		strings.Contains(string(encoded), "final\"") {
		t.Fatalf("control frame includes final or exceeds 64KiB: %d bytes, %v", len(encoded), err)
	}
	if MaxMessageBytes != 64*1024 {
		t.Fatal("global control-frame limit changed")
	}
}

func TestRemoteSubagentResultProtocolSpecificLimits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		protocol string
		bytes    int
		valid    bool
	}{
		{"text-boundary", "text", maxRemoteSubagentTextBytes, true},
		{"text-oversize", "text", maxRemoteSubagentTextBytes + 1, false},
		{"pi-above-text-bound", "pi-json", 3 * 1024 * 1024, true},
		{"pi-boundary", "pi-json", MaxRemoteSubagentFinalBytes, true},
		{"pi-oversize", "pi-json", MaxRemoteSubagentFinalBytes + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := remoteResultRequest()
			request.Protocol = tc.protocol
			request.Final = strings.Repeat("x", tc.bytes)
			if valid := request.Validate() == nil; valid != tc.valid {
				t.Fatalf("protocol=%s bytes=%d valid=%v", tc.protocol, tc.bytes, valid)
			}
		})
	}
}

func TestRemoteSubagentResultClientRejectsOversize(t *testing.T) {
	client, handler := remoteResultFixture(t)
	request := remoteResultRequest()
	request.Final = strings.Repeat("x", MaxRemoteSubagentFinalBytes+1)
	if _, err := client.StoreRemoteSubagentResult(context.Background(), request); err == nil {
		t.Fatal("oversized final accepted")
	}
	if len(handler.stored) != 0 {
		t.Fatal("oversized result was persisted")
	}
}

func TestRemoteSubagentResultWireRejectsInvalidTransfers(t *testing.T) {
	for _, name := range []string{
		"unauthenticated", "oversize", "digest", "path", "wrong-operation", "old-protocol",
	} {
		t.Run(name, func(t *testing.T) {
			client, handler := remoteResultFixture(t)
			body := []byte("final")
			digest := sha256.Sum256(body)
			request := client.newRequest("store_remote_subagent_result")
			request.RemoteSubagentResult = &RemoteSubagentResultTransfer{
				RemoteSubagentResultRequest: remoteResultRequest(), Size: int64(len(body)),
				SHA256: "sha256:" + hex.EncodeToString(digest[:]),
			}
			sendBody := false
			switch name {
			case "unauthenticated":
				request.ControlToken = "invalid"
			case "oversize":
				request.RemoteSubagentResult.Size = MaxRemoteSubagentFinalBytes + 1
			case "digest":
				request.RemoteSubagentResult.SHA256 = "sha256:" + strings.Repeat("0", 64)
				sendBody = true
			case "wrong-operation":
				request.Type = "hello"
			case "old-protocol":
				request.ProtocolVersion = ProtocolVersionV2
			}
			conn, err := client.dial(context.Background(), 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			encoded, _ := json.Marshal(request)
			if name == "path" {
				encoded = []byte(strings.TrimSuffix(string(encoded), "}") +
					`,"full_result_path":"/etc/injected"}`)
			}
			if _, err := conn.Write(append(encoded, '\n')); err != nil {
				t.Fatal(err)
			}
			if sendBody {
				if _, err := conn.Write(body); err != nil {
					t.Fatal(err)
				}
			}
			var response Response
			if err := json.NewDecoder(conn).Decode(&response); err != nil {
				t.Fatal(err)
			}
			if response.OK || len(handler.stored) != 0 {
				t.Fatal("invalid transfer was persisted")
			}
		})
	}
}

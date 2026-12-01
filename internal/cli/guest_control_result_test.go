package cli

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/client"
	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func TestGuestControlRemoteSubagentResultUsesPrivateControlAndFullFinal(t *testing.T) {
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "result.sock"))
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "session-result"
	const eventToken = "result-event-token"
	final := strings.Repeat("result\n", 20000)
	requests := make(chan map[string]any, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(detachedtransport.ControlTokenHeader) != eventToken ||
			r.URL.Path != "/api/v1/sessions/"+sessionID+"/tools/remote_subagent/result" ||
			r.Method != http.MethodPost || r.Header.Get("X-AgentSH-Child-Capability") != "" {
			http.Error(w, "unauthorized route", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		requests <- body
		complete := true
		_ = json.NewEncoder(w).Encode(guestcontrol.RemoteSubagentStoredResult{
			FullResultPath: "/guest/output-artifacts/result.md", FinalTruncated: true,
			FinalTotalBytes: int64(len(final)), FinalInlineBytes: 64,
			ArtifactBytes: int64(len(final)), ArtifactComplete: &complete,
		})
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
	handler := &guestControlHandler{
		sessionID: sessionID, eventToken: eventToken,
		client: client.NewWithTimeout("unix://"+listener.Addr().String(), "", time.Second),
	}
	request := guestcontrol.RemoteSubagentResultRequest{
		Capability: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Final: final,
		Protocol: "pi-json", ProtocolSettled: true, ModelStopReason: "stop", ThresholdBytes: 64,
	}
	result, err := handler.StoreRemoteSubagentResult(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	body := <-requests
	if body["final"] != final || body["capability"] != request.Capability ||
		body["protocol"] != "pi-json" || body["protocol_settled"] != true ||
		body["model_stop_reason"] != "stop" || body["threshold_bytes"] != float64(64) {
		t.Fatal("result body lost full final or metadata")
	}
	if _, ok := body["full_result_path"]; ok {
		t.Fatal("host supplied artifact path")
	}
	if result.FullResultPath != "/guest/output-artifacts/result.md" ||
		result.ArtifactComplete == nil || !*result.ArtifactComplete ||
		result.ArtifactBytes != int64(len(final)) {
		t.Fatalf("result metadata=%+v", result)
	}
}

func TestGuestControlRemoteSubagentResultRejectsMissingPrivateControl(t *testing.T) {
	request := guestcontrol.RemoteSubagentResultRequest{
		Capability: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Final: "result",
		Protocol: "text", ThresholdBytes: 32,
	}
	var handler *guestControlHandler
	if _, err := handler.StoreRemoteSubagentResult(context.Background(), request); err == nil {
		t.Fatal("nil control handler accepted")
	}
	handler = &guestControlHandler{client: client.NewWithTimeout("http://unused", "", time.Second)}
	if _, err := handler.StoreRemoteSubagentResult(context.Background(), request); err == nil {
		t.Fatal("control without private event token accepted")
	}
	handler.eventToken = "event"
	request.Final = strings.Repeat("x", guestcontrol.MaxRemoteSubagentFinalBytes+1)
	if _, err := handler.StoreRemoteSubagentResult(context.Background(), request); err == nil {
		t.Fatal("oversized final accepted")
	}
}

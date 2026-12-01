package guestcontrol

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type remoteSubagentTestHandler struct {
	*fakeHandler
	prepared  []RemoteSubagentPrepareRequest
	activated []string
	revoked   []string
}

func (h *remoteSubagentTestHandler) PrepareRemoteSubagent(
	_ context.Context,
	request RemoteSubagentPrepareRequest,
) (RemoteSubagentPrepared, error) {
	h.prepared = append(h.prepared, request)
	return RemoteSubagentPrepared{
		Capability: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		Cwd:        "/workspace/repo/worktree/pkg",
		TimeoutMS:  90_000,
	}, nil
}

func (h *remoteSubagentTestHandler) ActivateRemoteSubagent(
	_ context.Context,
	capability string,
) error {
	h.activated = append(h.activated, capability)
	return nil
}

func (h *remoteSubagentTestHandler) RevokeRemoteSubagent(
	_ context.Context,
	capability string,
) error {
	h.revoked = append(h.revoked, capability)
	return nil
}

func TestRemoteSubagentControlClientLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name     string
		protocol int
	}{
		{name: "v3", protocol: ProtocolVersionV3},
		{name: "v4", protocol: ProtocolVersionV4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testRemoteSubagentControlClientLifecycle(t, tc.protocol)
		})
	}
}

func testRemoteSubagentControlClientLifecycle(t *testing.T, protocol int) {
	manifest := testManifest(t.TempDir())
	manifest.ProtocolVersion = protocol
	if protocol == ProtocolVersionV4 {
		manifest.EgressPort = 18083
		manifest.EgressToken = strings.Repeat("5", 64)
	}
	handler := &remoteSubagentTestHandler{
		fakeHandler: &fakeHandler{handshake: testHandshake(manifest)},
	}
	dial := func(_ context.Context, cid, port uint32) (controlConn, error) {
		if cid != manifest.VSockCID || port != manifest.VSockPort {
			return nil, errors.New("unexpected VSOCK endpoint")
		}
		server, client := net.Pipe()
		go func() {
			_, _ = handleConnection(context.Background(), server, manifest, handler)
			_ = server.Close()
		}()
		return client, nil
	}
	client, err := newClient(manifest, dial, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	prepare := RemoteSubagentPrepareRequest{
		SubagentID: "subagent-child",
		RequestID:  "request-parent",
		Cwd:        "/workspace/repo/worktree/pkg",
		Depth:      1,
		TimeoutMS:  125_000,
	}
	prepared, err := client.PrepareRemoteSubagent(context.Background(), prepare)
	if err != nil {
		t.Fatal(err)
	}
	sibling := prepare
	sibling.SubagentID = "subagent-sibling"
	if _, err := client.PrepareRemoteSubagent(context.Background(), sibling); err != nil {
		t.Fatalf("parallel child prepare reused the parent request ID: %v", err)
	}
	wantCapability := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if prepared.Capability != wantCapability || prepared.Cwd != prepare.Cwd ||
		prepared.TimeoutMS != 90_000 {
		t.Fatalf("prepared = %+v", prepared)
	}
	if err := client.ActivateRemoteSubagent(context.Background(), prepared.Capability); err != nil {
		t.Fatal(err)
	}
	if err := client.RevokeRemoteSubagent(context.Background(), prepared.Capability); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(handler.prepared, []RemoteSubagentPrepareRequest{prepare, sibling}) ||
		!reflect.DeepEqual(handler.activated, []string{wantCapability}) ||
		!reflect.DeepEqual(handler.revoked, []string{wantCapability}) {
		t.Fatalf("remote lifecycle calls: prepare=%+v activate=%v revoke=%v",
			handler.prepared, handler.activated, handler.revoked)
	}
}

func TestRemoteSubagentClientVersionGuardsDoNotDial(t *testing.T) {
	manifest := testManifest(t.TempDir())
	dialCount := 0
	validDial := func(context.Context, uint32, uint32) (controlConn, error) {
		dialCount++
		return nil, errors.New("unexpected dial")
	}
	prepare := RemoteSubagentPrepareRequest{
		SubagentID: "subagent-child", RequestID: "request-parent",
		Cwd: "/workspace/repo", Depth: 1,
	}
	capability := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		name   string
		client *Client
	}{
		{name: "nil client"},
		{name: "missing dial", client: &Client{manifest: manifest}},
		{
			name: "v2",
			client: &Client{
				manifest: func() Manifest {
					legacy := manifest
					legacy.ProtocolVersion = ProtocolVersionV2
					legacy.VolumeID = ""
					return legacy
				}(),
				dial: validDial,
			},
		},
		{
			name: "invalid protocol",
			client: &Client{
				manifest: Manifest{ProtocolVersion: 99},
				dial:     validDial,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialCount = 0
			for _, operation := range []string{"prepare", "activate", "revoke"} {
				var err error
				switch operation {
				case "prepare":
					_, err = tc.client.PrepareRemoteSubagent(context.Background(), prepare)
				case "activate":
					err = tc.client.ActivateRemoteSubagent(context.Background(), capability)
				case "revoke":
					err = tc.client.RevokeRemoteSubagent(context.Background(), capability)
				}
				if err == nil {
					t.Fatalf("%s accepted an unavailable client", operation)
				}
			}
			if dialCount != 0 {
				t.Fatalf("unsupported client dialed %d times", dialCount)
			}
		})
	}
}

func TestRemoteSubagentWireValidationFailsClosed(t *testing.T) {
	valid := RemoteSubagentPrepareRequest{
		SubagentID: "subagent-a", RequestID: "request-a",
		Cwd: "/workspace/repo/worktree", Depth: 1, TimeoutMS: 1000,
	}
	for _, tc := range []struct {
		name string
		edit func(*RemoteSubagentPrepareRequest)
	}{
		{"outside", func(r *RemoteSubagentPrepareRequest) { r.Cwd = "/etc" }},
		{"unclean", func(r *RemoteSubagentPrepareRequest) { r.Cwd = "/workspace/../etc" }},
		{"depth zero", func(r *RemoteSubagentPrepareRequest) { r.Depth = 0 }},
		{"negative timeout", func(r *RemoteSubagentPrepareRequest) { r.TimeoutMS = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := valid
			tc.edit(&request)
			if err := request.Validate(); err == nil {
				t.Fatal("invalid prepare request was accepted")
			}
		})
	}
	if (RemoteSubagentPrepared{Capability: strings.Repeat("a", 43),
		Cwd: "/workspace", TimeoutMS: 0}).Validate() == nil {
		t.Fatal("zero effective timeout was accepted")
	}
	if filepath.Clean(valid.Cwd) != valid.Cwd {
		t.Fatal("test fixture cwd is not canonical")
	}
}

package guestcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"
)

func pipeDialer(t *testing.T, manifest Manifest, handler Handler) dialControlFunc {
	t.Helper()
	return func(_ context.Context, cid, port uint32) (controlConn, error) {
		if cid != manifest.VSockCID || port != manifest.VSockPort {
			return nil, fmt.Errorf("unexpected endpoint %d:%d", cid, port)
		}
		server, client := net.Pipe()
		go func() {
			_, _ = handleConnection(context.Background(), server, manifest, handler)
			_ = server.Close()
		}()
		return client, nil
	}
}

func TestClientAuthenticatesGuestOperations(t *testing.T) {
	manifest := testManifest(t.TempDir())
	handshake := testHandshake(manifest)
	handshake.NetworkReady = true
	handler := &fakeHandler{handshake: handshake}
	client, err := newClient(manifest, pipeDialer(t, manifest, handler), time.Second)
	if err != nil {
		t.Fatal(err)
	}

	gotHandshake, err := client.Hello(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotHandshake, handshake) {
		t.Fatalf("handshake = %+v, want %+v", gotHandshake, handshake)
	}
	probe, err := client.ExecProbe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if probe.ExitCode != 0 || probe.Stdout != "probe\n" {
		t.Fatalf("probe = %+v", probe)
	}
	if err := client.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if handler.execs != 1 || handler.shutdowns != 1 {
		t.Fatalf("handler calls exec=%d shutdown=%d", handler.execs, handler.shutdowns)
	}
}

func TestClientRetainsProtocolV2Operations(t *testing.T) {
	manifest := testManifest(t.TempDir())
	manifest.ProtocolVersion = ProtocolVersionV2
	manifest.VolumeID = ""
	handshake := testHandshake(manifest)
	handler := &fakeHandler{handshake: handshake}
	client, err := newClient(manifest, pipeDialer(t, manifest, handler), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Hello(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProtocolVersion != ProtocolVersionV2 || got.VolumeID != "" {
		t.Fatalf("legacy handshake = %+v", got)
	}
	if _, err := client.ExecProbe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestClientRefusesGuestWithoutStrictNetworkReadiness(t *testing.T) {
	manifest := testManifest(t.TempDir())
	handler := &fakeHandler{handshake: testHandshake(manifest)}
	client, err := newClient(manifest, pipeDialer(t, manifest, handler), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Hello(context.Background(), true); err == nil {
		t.Fatal("strict host admission accepted a guest without network readiness")
	}
	if _, err := client.Hello(context.Background(), false); err != nil {
		t.Fatalf("diagnostic host admission rejected the expected bring-up guest: %v", err)
	}
}

func TestClientRejectsResponseIdentityMismatch(t *testing.T) {
	manifest := testManifest(t.TempDir())
	dial := func(context.Context, uint32, uint32) (controlConn, error) {
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			var request Request
			_ = json.NewDecoder(server).Decode(&request)
			_ = json.NewEncoder(server).Encode(Response{
				ProtocolVersion: ProtocolVersion,
				Type:            request.Type,
				RequestID:       "substituted-request",
				OK:              true,
				Handshake: func() *Handshake {
					value := testHandshake(manifest)
					return &value
				}(),
			})
		}()
		return client, nil
	}
	client, err := newClient(manifest, dial, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Hello(context.Background(), false); err == nil {
		t.Fatal("guest response with a substituted request identity was accepted")
	}
}

func TestClientHonorsCancellationDuringDial(t *testing.T) {
	manifest := testManifest(t.TempDir())
	dial := func(ctx context.Context, _ uint32, _ uint32) (controlConn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	client, err := newClient(manifest, dial, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Hello(ctx, false); err != context.Canceled {
		t.Fatalf("cancelled hello error = %v, want context.Canceled", err)
	}
}

type dialDeadlineConn struct {
	net.Conn
	deadlines []time.Time
	closed    chan struct{}
	once      sync.Once
}

func (c *dialDeadlineConn) SetDeadline(deadline time.Time) error {
	c.deadlines = append(c.deadlines, deadline)
	return c.Conn.SetDeadline(deadline)
}

func (c *dialDeadlineConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func TestOperationDeadlinesIncludeDialAndReleaseSupervisorStream(t *testing.T) {
	manifest := testManifest(t.TempDir())
	dialFailure := errors.New("injected dial failure")
	operations := []struct {
		name   string
		budget time.Duration
		port   uint32
		run    func(*testing.T, context.Context, *Client) error
	}{
		{
			"control",
			defaultClientTimeout,
			manifest.VSockPort,
			func(_ *testing.T, ctx context.Context, c *Client) error {
				return c.Shutdown(ctx)
			},
		},
		{
			"supervisor",
			defaultClientTimeout,
			manifest.SupervisorPort,
			func(_ *testing.T, ctx context.Context, c *Client) error {
				conn, err := c.ConnectSupervisor(ctx)
				if conn != nil {
					_ = conn.Close()
				}
				return err
			},
		},
		{
			"artifact",
			artifactTransferTimeout,
			manifest.VSockPort,
			func(_ *testing.T, ctx context.Context, c *Client) error {
				conn, _, err := c.openArtifactConnection(ctx, "artifact_import", nil)
				if conn != nil {
					_ = conn.Close()
				}
				return err
			},
		},
		{
			"egress-probe",
			5 * time.Second,
			19083,
			func(_ *testing.T, ctx context.Context, c *Client) error {
				r := &EgressRelay{dial: c.dial, hostPort: 19083}
				return r.ProbeHost(ctx)
			},
		},
		{
			"egress-auth",
			5 * time.Second,
			19083,
			func(t *testing.T, ctx context.Context, c *Client) error {
				listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", "0"))
				if err != nil {
					t.Skipf("IPv4 loopback is unavailable: %v", err)
				}
				dialed := make(chan error, 1)
				relay, err := newEgressRelay(
					listener,
					func(ctx context.Context, cid, port uint32) (controlConn, error) {
						conn, err := c.dial(ctx, cid, port)
						dialed <- contextOrError(ctx, err)
						return conn, err
					},
					19083,
					manifest.ControlToken,
				)
				if err != nil {
					_ = listener.Close()
					return err
				}
				served := make(chan error, 1)
				go func() { served <- relay.Serve(ctx) }()
				defer func() {
					_ = relay.Close()
					<-served
				}()
				local, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
				if err != nil {
					return err
				}
				defer local.Close()
				// The failed/late host connection must close the accepted guest.
				_, _ = local.Read(make([]byte, 1))
				return <-dialed
			},
		},
	}
	for _, operation := range operations {
		for _, mode := range []string{
			"budget", "earlier-deadline", "cancel-during-dial", "connection-and-error",
		} {
			t.Run(operation.name+"/"+mode, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				parentDeadline := time.Now().Add(time.Second)
				if mode == "earlier-deadline" {
					var deadlineCancel context.CancelFunc
					ctx, deadlineCancel = context.WithDeadline(ctx, parentDeadline)
					defer deadlineCancel()
				}
				var returned *dialDeadlineConn
				start := time.Now()
				dial := func(dialCtx context.Context, cid, port uint32) (controlConn, error) {
					wantCID := manifest.VSockCID
					if operation.name == "egress-probe" || operation.name == "egress-auth" {
						wantCID = HostVSockCID
					}
					if cid != wantCID || port != operation.port {
						t.Errorf("endpoint = %d:%d, want %d:%d", cid, port, wantCID, operation.port)
					}
					deadline, ok := dialCtx.Deadline()
					if !ok {
						t.Error("dial context has no operation deadline")
					} else if mode == "earlier-deadline" {
						if !deadline.Equal(parentDeadline) {
							t.Errorf(
								"dial deadline = %v, want earlier caller %v",
								deadline,
								parentDeadline,
							)
						}
					} else if deadline.Before(start.Add(operation.budget)) ||
						deadline.After(time.Now().Add(operation.budget)) {
						t.Errorf(
							"dial deadline does not preserve %v budget: %v",
							operation.budget,
							deadline,
						)
					}
					if mode == "budget" || mode == "earlier-deadline" {
						return nil, dialFailure
					}
					peer, conn := net.Pipe()
					_ = peer.Close()
					returned = &dialDeadlineConn{Conn: conn, closed: make(chan struct{})}
					t.Cleanup(func() { _ = returned.Close() })
					if mode == "cancel-during-dial" {
						cancel()
						<-dialCtx.Done()
						return returned, nil
					}
					return returned, dialFailure
				}
				client, err := newClient(manifest, dial, defaultClientTimeout)
				if err != nil {
					t.Fatal(err)
				}
				err = operation.run(t, ctx, client)
				wantErr := dialFailure
				if mode == "cancel-during-dial" {
					wantErr = context.Canceled
				}
				if !errors.Is(err, wantErr) {
					t.Fatalf("operation error = %v, want %v", err, wantErr)
				}
				if mode == "connection-and-error" || mode == "cancel-during-dial" {
					select {
					case <-returned.closed:
					default:
						t.Error("error/late dial connection was not closed")
					}
				}
			})
		}
	}

	for _, operation := range operations[:3] {
		for _, expired := range []bool{false, true} {
			name := "cancelled-before-dial"
			wantErr := context.Canceled
			if expired {
				name = "expired-before-dial"
				wantErr = context.DeadlineExceeded
			}
			t.Run(operation.name+"/"+name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				if expired {
					cancel()
					ctx, cancel = context.WithDeadline(
						context.Background(),
						time.Now().Add(-time.Second),
					)
				} else {
					cancel()
				}
				defer cancel()
				client, err := newClient(
					manifest,
					func(context.Context, uint32, uint32) (controlConn, error) {
						t.Error("dial called after caller cancellation/deadline")
						return nil, dialFailure
					},
					defaultClientTimeout,
				)
				if err != nil {
					t.Fatal(err)
				}
				if err := operation.run(t, ctx, client); !errors.Is(err, wantErr) {
					t.Fatalf("operation error = %v, want %v", err, wantErr)
				}
			})
		}
		t.Run(operation.name+"/remaining-budget-and-handoff", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var dialCtx context.Context
			peer, conn := net.Pipe()
			defer peer.Close()
			returned := &dialDeadlineConn{Conn: conn, closed: make(chan struct{})}
			defer returned.Close()
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				if operation.name == "control" {
					var request Request
					if json.NewDecoder(peer).Decode(&request) == nil {
						_ = json.NewEncoder(peer).Encode(Response{
							ProtocolVersion: manifest.ProtocolVersion, Type: request.Type,
							RequestID: request.RequestID, OK: true,
						})
					}
				} else if operation.name == "supervisor" {
					var request ProxyRequest
					if json.NewDecoder(peer).Decode(&request) == nil {
						_ = json.NewEncoder(peer).Encode(ProxyResponse{
							ProtocolVersion: manifest.ProtocolVersion, Type: "connect",
							RequestID: request.RequestID, OK: true,
						})
						_, _ = io.Copy(peer, peer)
					}
				} else {
					_, _ = io.Copy(io.Discard, peer)
				}
			}()
			client, err := newClient(
				manifest,
				func(ctx context.Context, _, _ uint32) (controlConn, error) {
					dialCtx = ctx
					return returned, nil
				},
				defaultClientTimeout,
			)
			if err != nil {
				t.Fatal(err)
			}
			var stream io.ReadWriteCloser
			switch operation.name {
			case "control":
				err = client.Shutdown(ctx)
			case "supervisor":
				stream, err = client.ConnectSupervisor(ctx)
			case "artifact":
				stream, _, err = client.openArtifactConnection(ctx, "artifact_import", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			deadline, _ := dialCtx.Deadline()
			if len(returned.deadlines) == 0 || !returned.deadlines[0].Equal(deadline) {
				t.Fatalf(
					"FD deadlines = %v, want unchanged dial deadline %v",
					returned.deadlines,
					deadline,
				)
			}
			if operation.name == "supervisor" {
				defer stream.Close()
				if len(returned.deadlines) != 2 || !returned.deadlines[1].IsZero() {
					t.Fatalf("supervisor deadlines not cleared: %v", returned.deadlines)
				}
				if dialCtx.Err() != context.Canceled {
					t.Fatalf("authentication context not released: %v", dialCtx.Err())
				}
				cancel()
				if _, err := stream.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				response := make([]byte, 4)
				if _, err := io.ReadFull(
					stream,
					response,
				); err != nil ||
					string(response) != "ping" {
					t.Fatalf("stream after auth context cancellation = %q, %v", response, err)
				}
			} else if operation.name == "artifact" {
				if dialCtx.Err() != nil {
					t.Fatalf("transfer context ended after dial: %v", dialCtx.Err())
				}
				cancel()
				<-returned.closed
				_ = stream.Close()
			}
			_ = returned.Close()
			<-serverDone
		})
	}
}

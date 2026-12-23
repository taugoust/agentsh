package guestcontrol

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const defaultClientTimeout = 30 * time.Second

type controlConn interface {
	deadlineReadWriter
	io.Closer
}

type dialControlFunc func(context.Context, uint32, uint32) (controlConn, error)

// Client is the authenticated host-side client for one exact guest control
// endpoint. It never accepts credentials or endpoint identity per operation.
type Client struct {
	manifest Manifest
	dial     dialControlFunc
	timeout  time.Duration
}

func NewVSockClient(manifest Manifest) (*Client, error) {
	return newClient(manifest, dialVSock, defaultClientTimeout)
}

func newClient(manifest Manifest, dial dialControlFunc, timeout time.Duration) (*Client, error) {
	if err := manifest.Validate(
		manifest.Workspace,
		manifest.Profile,
		manifest.ProfileDigest,
		[]string{manifest.Policy},
	); err != nil {
		return nil, err
	}
	if dial == nil {
		return nil, fmt.Errorf("guest control dialer is unavailable")
	}
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	return &Client{manifest: manifest, dial: dial, timeout: timeout}, nil
}

// Hello authenticates and validates the exact guest identity. Providers that
// publish ordinary Pi tools must require strict network readiness.
func (c *Client) Hello(ctx context.Context, requireNetworkReady bool) (Handshake, error) {
	response, err := c.exchange(ctx, "hello")
	if err != nil {
		return Handshake{}, err
	}
	if response.Handshake == nil {
		return Handshake{}, fmt.Errorf("guest control hello response omitted the handshake")
	}
	if err := response.Handshake.Validate(c.manifest); err != nil {
		return Handshake{}, err
	}
	if requireNetworkReady && !response.Handshake.NetworkReady {
		return Handshake{}, fmt.Errorf("guest control strict network enforcement is not ready")
	}
	return *response.Handshake, nil
}

func (c *Client) ExecProbe(ctx context.Context) (ExecProbeResult, error) {
	response, err := c.exchange(ctx, "exec_probe")
	if err != nil {
		return ExecProbeResult{}, err
	}
	if response.ExecProbe == nil {
		return ExecProbeResult{}, fmt.Errorf("guest control exec probe response omitted its result")
	}
	return *response.ExecProbe, nil
}

func (c *Client) Shutdown(ctx context.Context) error {
	_, err := c.exchange(ctx, "shutdown")
	return err
}

func (c *Client) PrepareRemoteSubagent(
	ctx context.Context,
	prepare RemoteSubagentPrepareRequest,
) (RemoteSubagentPrepared, error) {
	if err := c.validateRemoteSubagentClient(); err != nil {
		return RemoteSubagentPrepared{}, err
	}
	if err := prepare.Validate(); err != nil {
		return RemoteSubagentPrepared{}, err
	}
	request := c.newRequest("prepare_remote_subagent")
	request.RemoteSubagentPrepare = &prepare
	response, err := c.exchangeRequest(ctx, request)
	if err != nil {
		return RemoteSubagentPrepared{}, err
	}
	if response.RemoteSubagentPrepared == nil || response.RemoteSubagentPrepared.Validate() != nil {
		return RemoteSubagentPrepared{}, errors.New(
			"guest control response omitted a valid remote subagent capability",
		)
	}
	return *response.RemoteSubagentPrepared, nil
}

func (c *Client) ActivateRemoteSubagent(ctx context.Context, capability string) error {
	return c.exchangeRemoteSubagentLifecycle(ctx, "activate_remote_subagent", capability)
}

func (c *Client) RevokeRemoteSubagent(ctx context.Context, capability string) error {
	return c.exchangeRemoteSubagentLifecycle(ctx, "revoke_remote_subagent", capability)
}

func (c *Client) exchangeRemoteSubagentLifecycle(
	ctx context.Context,
	operation string,
	capability string,
) error {
	if err := c.validateRemoteSubagentClient(); err != nil {
		return err
	}
	request := c.newRequest(operation)
	request.RemoteSubagentCapability = capability
	if err := request.ValidateRemoteSubagent(); err != nil {
		return err
	}
	_, err := c.exchangeRequest(ctx, request)
	return err
}

func (c *Client) validateRemoteSubagentClient() error {
	if c == nil || c.dial == nil {
		return errors.New("guest control client is unavailable")
	}
	if c.manifest.ProtocolVersion != ProtocolVersionV3 &&
		c.manifest.ProtocolVersion != ProtocolVersionV4 {
		return errors.New("remote subagents require guest control protocol version 3")
	}
	return nil
}

func (c *Client) exchange(ctx context.Context, operation string) (Response, error) {
	return c.exchangeRequest(ctx, c.newRequest(operation))
}

func (c *Client) exchangeRequest(ctx context.Context, request Request) (Response, error) {
	if c == nil || c.dial == nil {
		return Response{}, fmt.Errorf("guest control client is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	requestID := request.RequestID
	operation := request.Type
	conn, err := dialControlConnection(ctx, c.dial, c.manifest.VSockCID, c.manifest.VSockPort)
	if err != nil {
		return Response{}, fmt.Errorf("dial guest control endpoint: %w", err)
	}
	defer conn.Close()

	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return Response{}, fmt.Errorf("set guest control deadline: %w", err)
	}
	stopWatch := watchControlCancellation(ctx, conn)
	defer stopWatch()

	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return Response{}, contextOrError(ctx, fmt.Errorf("write guest control request: %w", err))
	}
	reader := bufio.NewReader(io.LimitReader(conn, MaxMessageBytes+1))
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return Response{}, contextOrError(ctx, fmt.Errorf("read guest control response: %w", err))
	}
	if len(line) > MaxMessageBytes {
		return Response{}, fmt.Errorf("guest control response exceeded limit")
	}
	decoder := json.NewDecoder(strings.NewReader(string(line)))
	decoder.DisallowUnknownFields()
	var response Response
	if err := decoder.Decode(&response); err != nil || requireJSONEOF(decoder) != nil {
		return Response{}, fmt.Errorf("decode guest control response")
	}
	if response.ProtocolVersion != c.manifest.ProtocolVersion || response.Type != operation ||
		response.RequestID != requestID {
		return Response{}, fmt.Errorf("guest control response identity mismatch")
	}
	if !response.OK {
		if strings.TrimSpace(response.Error) == "" {
			return Response{}, fmt.Errorf("guest control %s failed", operation)
		}
		return Response{}, fmt.Errorf(
			"guest control %s failed: %s",
			operation,
			boundedError(errors.New(response.Error)),
		)
	}
	if response.Error != "" {
		return Response{}, fmt.Errorf("guest control successful response included an error")
	}
	return response, nil
}

func (c *Client) newRequest(operation string) Request {
	return Request{
		ProtocolVersion: c.manifest.ProtocolVersion,
		Type:            operation,
		LaunchNonce:     c.manifest.LaunchNonce,
		ControlToken:    c.manifest.ControlToken,
		RequestID:       uuid.NewString(),
	}
}

// dialControlConnection rejects late connections, including dialers that return
// both a connection and an error. The caller supplies the operation's context.
func dialControlConnection(
	ctx context.Context,
	dial dialControlFunc,
	cid, port uint32,
) (controlConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := dial(ctx, cid, port)
	err = contextOrError(ctx, err)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	return conn, nil
}

// Stopping waits for an in-flight close, so an authenticated stream cannot be
// handed off while its authentication cancellation watcher can still close it.
func watchControlCancellation(ctx context.Context, conn io.Closer) func() {
	stopped := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopped:
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(stopped) })
		<-done
	}
}

func contextOrError(ctx context.Context, err error) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	return err
}

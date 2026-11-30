package nethelper

import (
	"context"
	"encoding/json"
	"time"
)

// nixDaemonClientTimeout bounds start/stop round trips. Starting runs
// systemd-run and attaches eBPF; stopping waits for the daemon's cgroup to
// empty. Both take longer than the ordinary five-second helper RPCs.
const nixDaemonClientTimeout = 60 * time.Second

type nixDaemonRequest interface {
	Validate() error
	ids() (requestID, sessionID string)
}

type nixDaemonResponse[R any] interface {
	*R
	header() *NixDaemonResponseHeader
}

// dispatchNixDaemon decodes a start or stop request and runs it through the
// configured controller.
func dispatchNixDaemon[Req nixDaemonRequest, Resp any, PResp nixDaemonResponse[Resp]](
	s *Server,
	raw json.RawMessage,
	decode func([]byte) (Req, error),
	call func(NixDaemonController, Req) (Resp, error),
) Resp {
	var out Resp
	head := PResp(&out).header()
	head.ProtocolVersion = CurrentProtocolVersion
	done, err := admitLifecycleOperation(s.Authorizer)
	if err != nil {
		head.Error = err.Error()
		return out
	}
	defer done()
	req, err := decode(raw)
	if err != nil {
		head.Error = err.Error()
		return out
	}
	requestID, sessionID := req.ids()
	if s.NixDaemons == nil {
		head.RequestID, head.SessionID = requestID, sessionID
		head.Error = "per-session nix daemons are not configured on this helper"
		return out
	}
	out, err = call(s.NixDaemons, req)
	head = PResp(&out).header()
	head.ProtocolVersion = CurrentProtocolVersion
	head.RequestID, head.SessionID = requestID, sessionID
	if err != nil {
		head.OK = false
		if head.Error == "" {
			head.Error = err.Error()
		}
	}
	return out
}

func (s *Server) dispatchStartNixDaemon(
	ctx context.Context,
	peer PeerInfo,
	raw json.RawMessage,
) StartNixDaemonResponse {
	return dispatchNixDaemon(s, raw, DecodeStartNixDaemonRequestJSON,
		func(c NixDaemonController, req StartNixDaemonRequest) (StartNixDaemonResponse, error) {
			return c.StartNixDaemon(ctx, peer, req)
		})
}

func (s *Server) dispatchStopNixDaemon(
	ctx context.Context,
	peer PeerInfo,
	raw json.RawMessage,
) StopNixDaemonResponse {
	return dispatchNixDaemon(s, raw, DecodeStopNixDaemonRequestJSON,
		func(c NixDaemonController, req StopNixDaemonRequest) (StopNixDaemonResponse, error) {
			return c.StopNixDaemon(ctx, peer, req)
		})
}

// nixDaemonRoundTrip sends a start or stop request and checks the response
// identity.
func nixDaemonRoundTrip[Req nixDaemonRequest, Resp any, PResp nixDaemonResponse[Resp]](
	ctx context.Context,
	c *Client,
	op Operation,
	req Req,
) (Resp, error) {
	var resp Resp
	if err := req.Validate(); err != nil {
		return resp, err
	}
	if err := c.withTimeout(nixDaemonClientTimeout).roundTrip(ctx, op, req, &resp); err != nil {
		return resp, err
	}
	head := PResp(&resp).header()
	requestID, sessionID := req.ids()
	if err := validateResponseIdentity(
		head.ProtocolVersion,
		head.RequestID,
		head.SessionID,
		requestID,
		sessionID,
	); err != nil {
		return resp, err
	}
	if !head.OK {
		return resp, responseError(head.Error)
	}
	return resp, nil
}

// StartNixDaemon asks the helper to start the session's Nix daemon.
func (c *Client) StartNixDaemon(
	ctx context.Context,
	req StartNixDaemonRequest,
) (StartNixDaemonResponse, error) {
	return nixDaemonRoundTrip[StartNixDaemonRequest, StartNixDaemonResponse](
		ctx, c, OperationStartNixDaemon, req)
}

// StopNixDaemon asks the helper to stop the session's Nix daemon.
func (c *Client) StopNixDaemon(
	ctx context.Context,
	req StopNixDaemonRequest,
) (StopNixDaemonResponse, error) {
	return nixDaemonRoundTrip[StopNixDaemonRequest, StopNixDaemonResponse](
		ctx, c, OperationStopNixDaemon, req)
}

// withTimeout returns a client sharing this client's transport settings with
// a longer per-request timeout.
func (c *Client) withTimeout(timeout time.Duration) *Client {
	if c == nil || c.Timeout >= timeout || c.Timeout <= 0 {
		return c
	}
	return &Client{
		SocketPath: c.SocketPath,
		Timeout:    timeout,
		MaxBytes:   c.MaxBytes,
		Dial:       c.Dial,
	}
}

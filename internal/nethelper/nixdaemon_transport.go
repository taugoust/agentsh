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

func (s *Server) dispatchStartNixDaemon(
	ctx context.Context,
	peer PeerInfo,
	raw json.RawMessage,
) StartNixDaemonResponse {
	done, err := admitLifecycleOperation(s.Authorizer)
	if err != nil {
		return StartNixDaemonResponse{
			ProtocolVersion: CurrentProtocolVersion,
			OK:              false,
			Error:           err.Error(),
		}
	}
	defer done()
	req, err := DecodeStartNixDaemonRequestJSON(raw)
	if err != nil {
		return StartNixDaemonResponse{
			ProtocolVersion: CurrentProtocolVersion,
			OK:              false,
			Error:           err.Error(),
		}
	}
	if s.NixDaemons == nil {
		return StartNixDaemonResponse{
			ProtocolVersion: CurrentProtocolVersion,
			RequestID:       req.RequestID,
			SessionID:       req.SessionID,
			OK:              false,
			Error:           "per-session nix daemons are not configured on this helper",
		}
	}
	resp, err := s.NixDaemons.StartNixDaemon(ctx, peer, req)
	resp.ProtocolVersion = CurrentProtocolVersion
	resp.RequestID = req.RequestID
	resp.SessionID = req.SessionID
	if err != nil {
		resp.OK = false
		if resp.Error == "" {
			resp.Error = err.Error()
		}
	}
	return resp
}

func (s *Server) dispatchStopNixDaemon(
	ctx context.Context,
	peer PeerInfo,
	raw json.RawMessage,
) StopNixDaemonResponse {
	done, err := admitLifecycleOperation(s.Authorizer)
	if err != nil {
		return StopNixDaemonResponse{
			ProtocolVersion: CurrentProtocolVersion,
			OK:              false,
			Error:           err.Error(),
		}
	}
	defer done()
	req, err := DecodeStopNixDaemonRequestJSON(raw)
	if err != nil {
		return StopNixDaemonResponse{
			ProtocolVersion: CurrentProtocolVersion,
			OK:              false,
			Error:           err.Error(),
		}
	}
	if s.NixDaemons == nil {
		return StopNixDaemonResponse{
			ProtocolVersion: CurrentProtocolVersion,
			RequestID:       req.RequestID,
			SessionID:       req.SessionID,
			OK:              false,
			Error:           "per-session nix daemons are not configured on this helper",
		}
	}
	resp, err := s.NixDaemons.StopNixDaemon(ctx, peer, req)
	resp.ProtocolVersion = CurrentProtocolVersion
	resp.RequestID = req.RequestID
	resp.SessionID = req.SessionID
	if err != nil {
		resp.OK = false
		if resp.Error == "" {
			resp.Error = err.Error()
		}
	}
	return resp
}

// StartNixDaemon asks the helper to start the session's Nix daemon.
func (c *Client) StartNixDaemon(
	ctx context.Context,
	req StartNixDaemonRequest,
) (StartNixDaemonResponse, error) {
	if err := req.Validate(); err != nil {
		return StartNixDaemonResponse{}, err
	}
	var resp StartNixDaemonResponse
	if err := c.withTimeout(nixDaemonClientTimeout).roundTrip(
		ctx,
		OperationStartNixDaemon,
		req,
		&resp,
	); err != nil {
		return resp, err
	}
	if err := validateResponseIdentity(
		resp.ProtocolVersion,
		resp.RequestID,
		resp.SessionID,
		req.RequestID,
		req.SessionID,
	); err != nil {
		return resp, err
	}
	if !resp.OK {
		return resp, responseError(resp.Error)
	}
	return resp, nil
}

// StopNixDaemon asks the helper to stop the session's Nix daemon.
func (c *Client) StopNixDaemon(
	ctx context.Context,
	req StopNixDaemonRequest,
) (StopNixDaemonResponse, error) {
	if err := req.Validate(); err != nil {
		return StopNixDaemonResponse{}, err
	}
	var resp StopNixDaemonResponse
	if err := c.withTimeout(nixDaemonClientTimeout).roundTrip(
		ctx,
		OperationStopNixDaemon,
		req,
		&resp,
	); err != nil {
		return resp, err
	}
	if err := validateResponseIdentity(
		resp.ProtocolVersion,
		resp.RequestID,
		resp.SessionID,
		req.RequestID,
		req.SessionID,
	); err != nil {
		return resp, err
	}
	if !resp.OK {
		return resp, responseError(resp.Error)
	}
	return resp, nil
}

// withTimeout returns a client sharing this client's transport settings with
// a longer per-request timeout.
func (c *Client) withTimeout(timeout time.Duration) *Client {
	if c == nil {
		return nil
	}
	if c.Timeout >= timeout || c.Timeout <= 0 {
		return c
	}
	return &Client{
		SocketPath: c.SocketPath,
		Timeout:    timeout,
		MaxBytes:   c.MaxBytes,
		Dial:       c.Dial,
	}
}

package externalrunner

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/google/uuid"
)

const (
	hostEgressControlMetadataName = "egress-control.json"
	maxHostEgressResolutionBytes  = 16 * 1024
	maxHostEgressReasonBytes      = 1024
)

type hostEgressControlMetadata struct {
	SchemaVersion int    `json:"schema_version"`
	SessionID     string `json:"session_id"`
	SocketPath    string `json:"socket_path"`
	Token         string `json:"token"`
}

type hostEgressApprovalControl struct {
	manager   *approvals.Manager
	sessionID string
	token     string
	listener  net.Listener
	server    *http.Server
	metadata  string
	socket    string
	done      chan struct{}
	mu        sync.Mutex
	err       error
	closeOnce sync.Once
}

func hostEgressControlSocketPrefix(layout HostMonitorLayout) (string, string, error) {
	identity := layout.StateDir
	if identity == "" {
		identity = layout.HostDir
	}
	relayIdentityPath := hostMonitorRelayPath(identity, layout.HostDir)
	privateRelayDir := filepath.Dir(relayIdentityPath)
	draftKey := strings.TrimSuffix(filepath.Base(relayIdentityPath), ".sock")
	if len(draftKey) < 16 {
		return "", "", fmt.Errorf("host egress control relay identity is invalid")
	}
	return privateRelayDir, "eg-" + draftKey[:16] + "-", nil
}

func newHostEgressControlSocketPath(layout HostMonitorLayout) (string, error) {
	dir, prefix, err := hostEgressControlSocketPrefix(layout)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, prefix+uuid.NewString()+".sock"), nil
}

func reserveHostEgressControlSocketPath(
	layout HostMonitorLayout,
	reserve func(string) error,
) (string, error) {
	path, err := newHostEgressControlSocketPath(layout)
	if err != nil {
		return "", err
	}
	if reserve != nil {
		if err := reserve(path); err != nil {
			return "", err
		}
	}
	return path, nil
}

func startHostEgressApprovalControl(
	layout HostMonitorLayout,
	sessionID string,
	manager *approvals.Manager,
	reservedSocketPaths ...string,
) (*hostEgressApprovalControl, error) {
	if manager == nil || sessionID == "" {
		return nil, fmt.Errorf("host egress approval control binding is incomplete")
	}
	socketPath := ""
	if len(reservedSocketPaths) > 0 {
		socketPath = reservedSocketPaths[0]
	}
	if socketPath == "" {
		var err error
		socketPath, err = newHostEgressControlSocketPath(layout)
		if err != nil {
			return nil, err
		}
	}
	expectedDir, prefix, err := hostEgressControlSocketPrefix(layout)
	if err != nil {
		return nil, err
	}
	name := filepath.Base(socketPath)
	idText := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".sock")
	id, idErr := uuid.Parse(idText)
	if filepath.Dir(socketPath) != expectedDir || !strings.HasPrefix(name, prefix) ||
		!strings.HasSuffix(name, ".sock") ||
		idErr != nil ||
		id == uuid.Nil ||
		id.String() != idText {
		return nil, fmt.Errorf("reserved host egress control socket path is invalid")
	}
	if err := prepareHostMonitorRelayPath(socketPath); err != nil {
		return nil, fmt.Errorf("prepare private host egress socket path: %w", err)
	}
	token, err := newProviderSecret()
	if err != nil {
		return nil, fmt.Errorf("generate host egress approval control token: %w", err)
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen on host egress approval control socket: %w", err)
	}
	cleanup := func() { _ = listener.Close(); _ = os.Remove(socketPath) }
	if err := os.Chmod(socketPath, 0o600); err != nil {
		cleanup()
		return nil, fmt.Errorf("protect host egress approval control socket: %w", err)
	}
	metadataPath := filepath.Join(layout.HostDir, hostEgressControlMetadataName)
	metadata, err := json.Marshal(hostEgressControlMetadata{
		SchemaVersion: 1,
		SessionID:     sessionID,
		SocketPath:    socketPath,
		Token:         token,
	})
	if err != nil {
		cleanup()
		return nil, err
	}
	metadata = append(metadata, '\n')
	if err := writeHostEgressControlMetadata(metadataPath, layout.HostDir, metadata); err != nil {
		cleanup()
		return nil, err
	}
	control := &hostEgressApprovalControl{
		manager: manager, sessionID: sessionID, token: token,
		listener: listener, metadata: metadataPath, socket: socketPath,
		done: make(chan struct{}),
	}
	control.server = &http.Server{
		Handler: control, ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024,
	}
	go control.serve()
	return control, nil
}

func writeHostEgressControlMetadata(path, directory string, data []byte) error {
	temporary := path + ".tmp-" + uuid.NewString()
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create temporary host egress control metadata: %w", err)
	}
	written, writeErr := file.Write(data)
	if writeErr == nil && written != len(data) {
		writeErr = io.ErrShortWrite
	}
	writeErr = errors.Join(writeErr, file.Sync(), file.Close())
	if writeErr != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("write temporary host egress control metadata: %w", writeErr)
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("replace host egress control metadata: %w", err)
	}
	if err := syncDirectory(directory); err != nil {
		_ = removeControlArtifact(path)
		return fmt.Errorf("persist host egress control metadata replacement: %w", err)
	}
	return nil
}

func (c *hostEgressApprovalControl) serve() {
	err := c.server.Serve(c.listener)
	if err != nil && err != http.ErrServerClosed {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
	}
	close(c.done)
}

func (c *hostEgressApprovalControl) Done() <-chan struct{} { return c.done }

func (c *hostEgressApprovalControl) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *hostEgressApprovalControl) Close() error {
	var result error
	c.closeOnce.Do(func() {
		result = c.server.Close()
		<-c.done
		c.manager.ClearSession(context.Background(), c.sessionID)
		result = errors.Join(
			result,
			removeControlArtifact(c.metadata),
			removeControlArtifact(c.socket),
		)
	})
	return result
}

func removeControlArtifact(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (c *hostEgressApprovalControl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	prefix := "/api/v1/sessions/" + c.sessionID + "/approvals"
	if r.URL.Path == prefix+"/hello" && r.Method == http.MethodGet {
		writeHostEgressJSON(w, http.StatusOK, map[string]string{"session_id": c.sessionID})
		return
	}
	if r.URL.Path == prefix && r.Method == http.MethodGet {
		writeHostEgressJSON(w, http.StatusOK, map[string]any{
			"approvals": c.manager.ListPendingForSession(c.sessionID),
		})
		return
	}
	approvalID := strings.TrimPrefix(r.URL.Path, prefix+"/")
	if r.Method != http.MethodPost || approvalID == "" || strings.Contains(approvalID, "/") {
		http.NotFound(w, r)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxHostEgressResolutionBytes)
	defer body.Close()
	var resolution approvals.Resolution
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&resolution); err != nil {
		http.Error(w, "invalid resolution", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(
		new(any),
	); err != io.EOF ||
		len(resolution.Reason) > maxHostEgressReasonBytes {
		http.Error(w, "invalid resolution", http.StatusBadRequest)
		return
	}
	if resolution.Scope == "" {
		resolution.Scope = approvals.ScopeOnce
	}
	if resolution.Scope != approvals.ScopeOnce && resolution.Scope != approvals.ScopeSession {
		http.Error(w, "invalid resolution scope", http.StatusBadRequest)
		return
	}
	target := approvals.Scope{
		Kind: resolution.ScopeKind, Key: resolution.ScopeKey,
		Label: resolution.ScopeLabel, Operation: resolution.ScopeOperation,
		Path: resolution.ScopePath, Rule: resolution.ScopeRule,
		Prefix: resolution.ScopePrefix,
	}
	if !c.manager.ResolveForSessionWithScopeTarget(
		c.sessionID, approvalID, resolution.Approved, resolution.Reason,
		resolution.Scope, target,
	) {
		http.Error(w, "approval is not pending for this Draft", http.StatusNotFound)
		return
	}
	writeHostEgressJSON(w, http.StatusOK, map[string]bool{"resolved": true})
}

func (c *hostEgressApprovalControl) authorized(r *http.Request) bool {
	const prefix = "Bearer "
	authorization := r.Header.Get("Authorization")
	if !strings.HasPrefix(authorization, prefix) {
		return false
	}
	provided := strings.TrimPrefix(authorization, prefix)
	if len(provided) != len(c.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(c.token)) == 1
}

func writeHostEgressJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

var _ http.Handler = (*hostEgressApprovalControl)(nil)

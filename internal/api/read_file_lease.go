package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/session"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// A read lease lets a byte-range read_file poller, such as a log watch, skip
// the approval step for one file after an approved read. It never skips file
// policy or the file identity check.
const (
	// readLeaseMaxTTL bounds every lease. Longer requests are shortened.
	readLeaseMaxTTL = 24 * time.Hour
	// readLeaseMaxPerSession bounds the live leases of one session.
	readLeaseMaxPerSession = 256
	// readLeaseTombstone keeps an expired lease known for a while so that its
	// holder is told it expired rather than that it is unknown.
	readLeaseTombstone = 10 * time.Minute
	readLeaseTokenSize = 32

	readLeaseFallbackFail     = "fail"
	readLeaseFallbackApproval = "approval"

	toolErrorReadLeaseInvalid  = "read_lease_invalid"
	toolErrorReadLeaseExpired  = "read_lease_expired"
	toolErrorReadLeaseMismatch = "read_lease_mismatch"
)

// readLeaseRequest is the read_file "lease" field. TTLMS asks for a new
// lease when the read is approved. Token presents an existing lease. Fallback
// says what happens when the presented lease is refused: "fail" (default)
// returns the refusal, "approval" continues with the normal approval path.
type readLeaseRequest struct {
	TTLMS    int64  `json:"ttl_ms,omitempty"`
	Token    string `json:"token,omitempty"`
	Fallback string `json:"fallback,omitempty"`
}

// readLeaseLane is the caller a lease belongs to: the parent (zero value) or
// one child capability.
type readLeaseLane struct {
	id         string
	capability [32]byte
}

func readLeaseLaneFor(claim *childCapabilityClaim) readLeaseLane {
	if claim == nil {
		return readLeaseLane{}
	}
	return readLeaseLane{id: claim.laneID, capability: claim.digest}
}

func (l readLeaseLane) name() string {
	if l.id == "" {
		return "parent"
	}
	return l.id
}

// readLease is immutable after it is stored, except stop.
type readLease struct {
	id         string
	digest     [32]byte
	sessionID  string
	sessionRef *session.Session
	lane       readLeaseLane
	// path is the resolved request path and target the same path with every
	// symlink resolved.
	path      string
	target    string
	identity  fileIdentity
	expiresAt time.Time
	// stop cancels the child revocation hook; guarded by readLeaseStore.mu.
	stop func() bool
}

// readLeaseRefusal is a refused lease. It is reported with its own code.
type readLeaseRefusal struct {
	code    string
	message string
}

func (e *readLeaseRefusal) Error() string { return e.message }

var (
	errReadLeaseInvalid = &readLeaseRefusal{
		code:    toolErrorReadLeaseInvalid,
		message: "read lease is unknown, released or revoked",
	}
	errReadLeaseExpired = &readLeaseRefusal{
		code:    toolErrorReadLeaseExpired,
		message: "read lease expired",
	}
)

func readLeaseMismatch(what string) *readLeaseRefusal {
	return &readLeaseRefusal{
		code:    toolErrorReadLeaseMismatch,
		message: "read lease was granted for a different " + what,
	}
}

// readLeaseStore holds leases by the SHA-256 digest of their token; the token
// itself is never stored or logged.
type readLeaseStore struct {
	mu     sync.Mutex
	now    func() time.Time
	leases map[[32]byte]*readLease
}

func newReadLeaseStore() *readLeaseStore {
	return &readLeaseStore{now: time.Now, leases: make(map[[32]byte]*readLease)}
}

func (a *App) readLeaseStore() *readLeaseStore {
	a.readLeaseOnce.Do(func() {
		if a.readLeases == nil {
			a.readLeases = newReadLeaseStore()
		}
	})
	return a.readLeases
}

func parseReadLeaseToken(token string) ([32]byte, bool) {
	if token == "" || len(token) > 128 {
		return [32]byte{}, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != readLeaseTokenSize {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(token)), true
}

// lookup returns the lease for token if it is live and belongs to the session
// and lane. An expired lease is removed and returned with the refusal so the
// caller can audit its end.
func (s *readLeaseStore) lookup(
	token, sessionID string,
	sessionRef *session.Session,
	lane readLeaseLane,
) (*readLease, *readLeaseRefusal) {
	digest, ok := parseReadLeaseToken(token)
	if !ok {
		return nil, errReadLeaseInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lease := s.leases[digest]
	if lease == nil {
		return nil, errReadLeaseInvalid
	}
	if lease.sessionID != sessionID {
		return nil, readLeaseMismatch("session")
	}
	if lease.lane != lane {
		return nil, readLeaseMismatch("lane")
	}
	if lease.sessionRef != sessionRef {
		s.removeLocked(lease)
		return nil, errReadLeaseInvalid
	}
	if !s.now().Before(lease.expiresAt) {
		s.removeLocked(lease)
		return lease, errReadLeaseExpired
	}
	return lease, nil
}

func (s *readLeaseStore) removeLocked(lease *readLease) {
	if s.leases[lease.digest] != lease {
		return
	}
	delete(s.leases, lease.digest)
	if lease.stop != nil {
		lease.stop()
		lease.stop = nil
	}
}

// end removes lease and reports whether it was still stored.
func (s *readLeaseStore) end(lease *readLease) bool {
	if lease == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := s.leases[lease.digest] == lease
	s.removeLocked(lease)
	return stored
}

func (s *readLeaseStore) endMatching(match func(*readLease) bool) []*readLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ended []*readLease
	for _, lease := range s.leases {
		if match(lease) {
			s.removeLocked(lease)
			ended = append(ended, lease)
		}
	}
	return ended
}

// grant stores a new lease and returns it with its token. It returns an
// empty token when the session already holds the maximum number of leases.
func (s *readLeaseStore) grant(lease *readLease, ttl time.Duration) (*readLease, string, error) {
	var secret [readLeaseTokenSize]byte
	if _, err := io.ReadFull(rand.Reader, secret[:]); err != nil {
		return nil, "", fmt.Errorf("generate read lease: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	lease.digest = sha256.Sum256([]byte(token))
	lease.id = "lease-" + uuid.NewString()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	lease.expiresAt = now.Add(ttl)
	live := 0
	for _, existing := range s.leases {
		if now.Sub(existing.expiresAt) > readLeaseTombstone {
			s.removeLocked(existing)
			continue
		}
		if existing.sessionID == lease.sessionID && now.Before(existing.expiresAt) {
			live++
		}
	}
	if live >= readLeaseMaxPerSession {
		return nil, "", nil
	}
	if _, exists := s.leases[lease.digest]; exists {
		return nil, "", errors.New("read lease collision")
	}
	s.leases[lease.digest] = lease
	return lease, token, nil
}

// watchRevocation ends lease when its child capability's lifecycle ends.
func (a *App) watchReadLeaseRevocation(lease *readLease, lifecycle context.Context) {
	if lifecycle == nil {
		return
	}
	store := a.readLeaseStore()
	stop := context.AfterFunc(lifecycle, func() {
		a.endReadLeasesForCapability(lease.sessionID, lease.lane.capability)
	})
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.leases[lease.digest] == lease {
		lease.stop = stop
	} else {
		stop()
	}
}

// endReadLeasesForSession ends every lease of a session that is torn down.
func (a *App) endReadLeasesForSession(sessionID string) {
	if a == nil || sessionID == "" {
		return
	}
	a.readLeaseStore().endMatching(func(lease *readLease) bool {
		return lease.sessionID == sessionID
	})
}

func (a *App) endReadLeasesForCapability(sessionID string, capability [32]byte) {
	ended := a.readLeaseStore().endMatching(func(lease *readLease) bool {
		return lease.sessionID == sessionID && lease.lane.capability == capability
	})
	for _, lease := range ended {
		a.auditReadLeaseEnd(context.Background(), lease, "child_revoked", nil)
	}
}

func (a *App) auditReadLeaseEnd(
	ctx context.Context,
	lease *readLease,
	reason string,
	actor piToolActor,
) {
	a.emitToolEvent(ctx, lease.sessionID, "read_file_lease_ended", "read", lease.path, actor,
		map[string]any{
			"lease_id": lease.id,
			"lane":     lease.lane.name(),
			"reason":   reason,
		})
}

// readLeaseGate travels in the read_file request context so file policy can
// skip the approval step for a leased read and record approvals that may back
// a new lease.
type readLeaseGate struct {
	skipApproval bool
	mu           sync.Mutex
	approvals    []string
}

type readLeaseGateKey struct{}

func readLeaseGateFrom(ctx context.Context) *readLeaseGate {
	if ctx == nil {
		return nil
	}
	gate, _ := ctx.Value(readLeaseGateKey{}).(*readLeaseGate)
	return gate
}

// readLeaseSkipsApproval reports whether a valid lease for this exact read
// replaces the approval step. Policy deny is decided before this.
func readLeaseSkipsApproval(ctx context.Context, operation string) bool {
	gate := readLeaseGateFrom(ctx)
	return gate != nil && gate.skipApproval && operation == "read"
}

// noteReadLeaseApproval records an approval, fresh or stored, that covered
// this read and can back a new lease.
func noteReadLeaseApproval(ctx context.Context, approval string) {
	if gate := readLeaseGateFrom(ctx); gate != nil {
		gate.mu.Lock()
		gate.approvals = append(gate.approvals, approval)
		gate.mu.Unlock()
	}
}

func (g *readLeaseGate) approvalIDs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.approvals...)
}

// readLeaseCall is the lease state of one read_file request. A nil call is a
// read without a lease and every method is a no-op.
type readLeaseCall struct {
	app       *App
	req       readLeaseRequest
	actor     piToolActor
	sessionID string
	session   *session.Session
	lane      readLeaseLane
	lifecycle context.Context
	gate      *readLeaseGate
	// lease is the presented lease this read uses, if it was accepted.
	lease *readLease
	// refused is why a presented lease was refused under fallback "approval".
	refused *readLeaseRefusal
}

func resolvedLeaseTarget(path string) (string, bool) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path, false
	}
	return filepath.Clean(target), true
}

// beginReadLease validates the lease field of a byte-range read and checks a
// presented lease against the request before any policy is evaluated. It
// writes the error response and returns false when the request must stop.
func (a *App) beginReadLease(
	w http.ResponseWriter,
	r *http.Request,
	sessionID string,
	req fileToolRequest,
) (*readLeaseCall, bool) {
	if req.Lease == nil {
		return nil, true
	}
	lr := *req.Lease
	switch {
	case req.ByteOffset == nil:
		writeToolError(w, http.StatusBadRequest, "lease requires byte_offset")
		return nil, false
	case lr.TTLMS < 0:
		writeToolError(w, http.StatusBadRequest, "lease ttl_ms must not be negative")
		return nil, false
	case lr.TTLMS == 0 && lr.Token == "":
		writeToolError(w, http.StatusBadRequest, "lease requires ttl_ms or token")
		return nil, false
	case lr.Fallback != "" && lr.Fallback != readLeaseFallbackFail &&
		lr.Fallback != readLeaseFallbackApproval:
		writeToolError(w, http.StatusBadRequest, "lease fallback must be fail or approval")
		return nil, false
	}
	claim, capabilityErr := a.authenticateChildCapability(r.Context(), r, sessionID)
	if capabilityErr != nil {
		writeChildCapabilityError(w, capabilityErr)
		return nil, false
	}
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		writeSessionNotFound(w, "session not found")
		return nil, false
	}
	call := &readLeaseCall{
		app: a, req: lr, actor: req.Actor, sessionID: sessionID, session: sess,
		lane: readLeaseLaneFor(claim), gate: &readLeaseGate{},
	}
	if claim != nil {
		call.lifecycle = claim.lifecycle
	}
	if lr.Token == "" {
		return call, true
	}
	lease, refusal := a.readLeaseStore().lookup(lr.Token, sessionID, sess, call.lane)
	if refusal == errReadLeaseExpired {
		a.auditReadLeaseEnd(r.Context(), lease, "expired", req.Actor)
	}
	if refusal == nil {
		refusal = call.matchRequest(lease, req)
		if refusal == nil {
			call.lease = lease
			call.gate.skipApproval = true
			return call, true
		}
	}
	if lr.Fallback != readLeaseFallbackApproval {
		writeReadLeaseRefusal(w, refusal, req.Path)
		return nil, false
	}
	call.refused = refusal
	return call, true
}

// matchRequest checks that the request names the leased file.
func (c *readLeaseCall) matchRequest(lease *readLease, req fileToolRequest) *readLeaseRefusal {
	rp, err := resolveToolPath(c.session, req.Path, req.Cwd)
	if err != nil || rp.Real != lease.path {
		return readLeaseMismatch("path")
	}
	if target, ok := resolvedLeaseTarget(rp.Real); ok && target != lease.target {
		return readLeaseMismatch("path")
	}
	if req.ExpectDevice != nil &&
		(fileIdentity{device: *req.ExpectDevice, inode: *req.ExpectInode}) != lease.identity {
		return readLeaseMismatch("file identity")
	}
	return nil
}

func (c *readLeaseCall) context(ctx context.Context) context.Context {
	if c == nil {
		return ctx
	}
	return context.WithValue(ctx, readLeaseGateKey{}, c.gate)
}

// checkResolved confirms that the path file policy was checked for is the
// leased one. It writes the refusal and returns false otherwise.
func (c *readLeaseCall) checkResolved(w http.ResponseWriter, rp resolvedToolPath) bool {
	if c == nil || c.lease == nil || rp.Real == c.lease.path {
		return true
	}
	writeReadLeaseRefusal(w, readLeaseMismatch("path"), rp.Virtual)
	return false
}

// expected pins a leased read to the leased file identity.
func (c *readLeaseCall) expected(expected *fileIdentity) *fileIdentity {
	if c == nil || c.lease == nil {
		return expected
	}
	identity := c.lease.identity
	return &identity
}

// identityChanged ends the lease after the leased path was rotated or swapped.
func (c *readLeaseCall) identityChanged(ctx context.Context) {
	if c == nil || c.lease == nil {
		return
	}
	if c.app.readLeaseStore().end(c.lease) {
		c.app.auditReadLeaseEnd(ctx, c.lease, "file_identity_changed", c.actor)
	}
}

// finish records the use of a lease, or grants one after an approved read,
// and reports it in result["lease"].
func (c *readLeaseCall) finish(ctx context.Context, rp resolvedToolPath, result map[string]any) {
	if c == nil {
		return
	}
	if c.lease != nil {
		c.app.emitToolEvent(ctx, c.sessionID, "read_file_lease_used", "read", rp.Virtual,
			c.actor, map[string]any{"lease_id": c.lease.id, "lane": c.lease.lane.name()})
		result["lease"] = map[string]any{
			"status":     "used",
			"lease_id":   c.lease.id,
			"expires_at": c.lease.expiresAt.UTC().Format(time.RFC3339Nano),
		}
		return
	}
	info := map[string]any{"status": "refused"}
	if c.refused != nil {
		info["code"] = c.refused.code
	}
	if c.req.TTLMS > 0 {
		info = c.grant(ctx, rp, result)
		if c.refused != nil {
			info["refused_code"] = c.refused.code
		}
	}
	result["lease"] = info
}

func (c *readLeaseCall) grant(
	ctx context.Context,
	rp resolvedToolPath,
	result map[string]any,
) map[string]any {
	approvalIDs := c.gate.approvalIDs()
	if len(approvalIDs) == 0 {
		return map[string]any{"status": "not_granted", "reason": "approval_not_required"}
	}
	device, deviceOK := result["device"].(uint64)
	inode, inodeOK := result["inode"].(uint64)
	if !deviceOK || !inodeOK || rp.OutputArtifact {
		return map[string]any{"status": "not_granted", "reason": "unsupported_file"}
	}
	ttl := readLeaseMaxTTL
	if c.req.TTLMS < readLeaseMaxTTL.Milliseconds() {
		ttl = time.Duration(c.req.TTLMS) * time.Millisecond
	}
	target, _ := resolvedLeaseTarget(rp.Real)
	lease, token, err := c.app.readLeaseStore().grant(&readLease{
		sessionID: c.sessionID, sessionRef: c.session, lane: c.lane,
		path: rp.Real, target: target, identity: fileIdentity{device: device, inode: inode},
	}, ttl)
	if err != nil {
		return map[string]any{"status": "not_granted", "reason": "internal_error"}
	}
	if lease == nil {
		return map[string]any{"status": "not_granted", "reason": "lease_limit"}
	}
	c.app.watchReadLeaseRevocation(lease, c.lifecycle)
	expiresAt := lease.expiresAt.UTC().Format(time.RFC3339Nano)
	c.app.emitToolEvent(ctx, c.sessionID, "read_file_lease_granted", "read", rp.Virtual,
		c.actor, map[string]any{
			"lease_id":   lease.id,
			"lane":       lease.lane.name(),
			"real_path":  lease.path,
			"device":     device,
			"inode":      inode,
			"ttl_ms":     ttl.Milliseconds(),
			"expires_at": expiresAt,
			"approvals":  approvalIDs,
		})
	return map[string]any{
		"status":     "granted",
		"token":      token,
		"lease_id":   lease.id,
		"ttl_ms":     ttl.Milliseconds(),
		"expires_at": expiresAt,
	}
}

func writeReadLeaseRefusal(w http.ResponseWriter, refusal *readLeaseRefusal, path string) {
	writeToolDomainError(w, http.StatusForbidden, refusal.code, refusal.message, path, refusal)
}

type releaseReadLeaseRequest struct {
	Token string `json:"token"`
}

// releaseReadLeaseTool ends a read lease of the calling session and lane.
func (a *App) releaseReadLeaseTool(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req releaseReadLeaseRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	if req.Token == "" {
		writeToolError(w, http.StatusBadRequest, "token is required")
		return
	}
	claim, capabilityErr := a.authenticateChildCapability(r.Context(), r, id)
	if capabilityErr != nil {
		writeChildCapabilityError(w, capabilityErr)
		return
	}
	sess, ok := a.sessions.Get(id)
	if !ok {
		writeSessionNotFound(w, "session not found")
		return
	}
	lease, refusal := a.readLeaseStore().lookup(req.Token, id, sess, readLeaseLaneFor(claim))
	if refusal != nil && refusal.code == toolErrorReadLeaseMismatch {
		writeReadLeaseRefusal(w, refusal, "")
		return
	}
	released := refusal == nil && a.readLeaseStore().end(lease)
	if released {
		a.auditReadLeaseEnd(r.Context(), lease, "released", nil)
	}
	writeJSON(w, http.StatusOK, toolResponse{OK: true, Result: map[string]any{
		"released": released,
	}})
}

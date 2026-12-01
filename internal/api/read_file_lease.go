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
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/session"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// A read lease lets a byte-range read_file poller, such as a log watch, skip
// the approval step for one file after an approval that said so. It never
// skips file policy, a stored deny or the file identity check.
const (
	// readLeaseMaxTTL bounds every lease. Longer requests are shortened.
	readLeaseMaxTTL = 24 * time.Hour
	// readLeaseMaxPerSession, readLeaseMaxPerLane and readLeaseMaxGlobal bound
	// the leases held, counting expired leases that are still retained.
	readLeaseMaxPerSession = 256
	readLeaseMaxPerLane    = 64
	readLeaseMaxGlobal     = 4096
	// readLeaseTombstone keeps an expired lease known for a while so that its
	// holder is told it expired rather than that it is unknown.
	readLeaseTombstone = 10 * time.Minute
	readLeaseTokenSize = 32

	readLeaseFallbackFail     = "fail"
	readLeaseFallbackApproval = "approval"

	toolErrorReadLeaseInvalid       = "read_lease_invalid"
	toolErrorReadLeaseExpired       = "read_lease_expired"
	toolErrorReadLeaseMismatch      = "read_lease_mismatch"
	toolErrorReadLeasePolicyChanged = "read_lease_policy_changed"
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
	// path is the resolved request path and target the file opened at grant,
	// with every symlink resolved.
	path     string
	target   string
	identity fileIdentity
	// rules maps each path whose approval the lease replaces to the policy
	// rule that asked for it.
	rules     map[string]string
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
	errReadLeasePolicyChanged = &readLeaseRefusal{
		code:    toolErrorReadLeasePolicyChanged,
		message: "file policy changed since the read lease was granted",
	}
)

func readLeaseMismatch(what string) *readLeaseRefusal {
	return &readLeaseRefusal{
		code:    toolErrorReadLeaseMismatch,
		message: "read lease was granted for a different " + what,
	}
}

// readLeaseStore holds leases by the SHA-256 digest of their token; the token
// itself is never stored or logged. bySession indexes the same leases.
type readLeaseStore struct {
	mu        sync.Mutex
	now       func() time.Time
	leases    map[[32]byte]*readLease
	bySession map[string]map[[32]byte]*readLease
}

func newReadLeaseStore() *readLeaseStore {
	return &readLeaseStore{
		now:       time.Now,
		leases:    make(map[[32]byte]*readLease),
		bySession: make(map[string]map[[32]byte]*readLease),
	}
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
	if session := s.bySession[lease.sessionID]; session != nil {
		delete(session, lease.digest)
		if len(session) == 0 {
			delete(s.bySession, lease.sessionID)
		}
	}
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

// endSession removes the leases of one session that match.
func (s *readLeaseStore) endSession(
	sessionID string,
	match func(*readLease) bool,
) []*readLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ended []*readLease
	for _, lease := range s.bySession[sessionID] {
		if match == nil || match(lease) {
			s.removeLocked(lease)
			ended = append(ended, lease)
		}
	}
	return ended
}

// sweepLocked drops leases that expired longer than readLeaseTombstone ago.
func (s *readLeaseStore) sweepLocked(leases map[[32]byte]*readLease, now time.Time) {
	for _, lease := range leases {
		if now.Sub(lease.expiresAt) > readLeaseTombstone {
			s.removeLocked(lease)
		}
	}
}

// grant stores a new lease and returns it with its token. It returns a nil
// lease and the exceeded limit when the store, the session or the lane
// already holds the maximum number of leases, expired ones included until
// they are swept.
func (s *readLeaseStore) grant(
	lease *readLease,
	ttl time.Duration,
) (*readLease, string, string, error) {
	var secret [readLeaseTokenSize]byte
	if _, err := io.ReadFull(rand.Reader, secret[:]); err != nil {
		return nil, "", "", fmt.Errorf("generate read lease: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	lease.digest = sha256.Sum256([]byte(token))
	lease.id = "lease-" + uuid.NewString()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	lease.expiresAt = now.Add(ttl)
	s.sweepLocked(s.bySession[lease.sessionID], now)
	if len(s.leases) >= readLeaseMaxGlobal {
		s.sweepLocked(s.leases, now)
	}
	if len(s.leases) >= readLeaseMaxGlobal {
		return nil, "", "global", nil
	}
	session := s.bySession[lease.sessionID]
	if len(session) >= readLeaseMaxPerSession {
		return nil, "", "session", nil
	}
	lane := 0
	for _, existing := range session {
		if existing.lane == lease.lane {
			lane++
		}
	}
	if lane >= readLeaseMaxPerLane {
		return nil, "", "lane", nil
	}
	if _, exists := s.leases[lease.digest]; exists {
		return nil, "", "", errors.New("read lease collision")
	}
	if session == nil {
		session = make(map[[32]byte]*readLease)
		s.bySession[lease.sessionID] = session
	}
	s.leases[lease.digest] = lease
	session[lease.digest] = lease
	return lease, token, "", nil
}

// watchReadLeaseRevocation ends lease when its child capability's lifecycle
// ends.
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
	a.readLeaseStore().endSession(sessionID, nil)
}

func (a *App) endReadLeasesForCapability(sessionID string, capability [32]byte) {
	ended := a.readLeaseStore().endSession(sessionID, func(lease *readLease) bool {
		return lease.lane.capability == capability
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

// readLeaseApproval is one approval, fresh or stored, that covered a path of
// a read. offered says the approval request told the approver about the
// lease.
type readLeaseApproval struct {
	id      string
	path    string
	rule    string
	offered bool
}

// readLeaseGate travels in the read_file request context. File policy asks it
// whether a presented lease replaces an approval, and records approvals that
// may back a new lease.
type readLeaseGate struct {
	mu sync.Mutex
	// lease is the presented lease, until policy ends it.
	lease            *readLease
	fallbackApproval bool
	// ended is why policy ended the lease during this read.
	ended string
	// offerTTL is the lease an approval request offers, or zero.
	offerTTL  time.Duration
	approvals []readLeaseApproval
}

type readLeaseGateKey struct{}

func readLeaseGateFrom(ctx context.Context) *readLeaseGate {
	if ctx == nil {
		return nil
	}
	gate, _ := ctx.Value(readLeaseGateKey{}).(*readLeaseGate)
	return gate
}

// readLeaseRule is a path whose read policy asks for approval under rule.
type readLeaseRule struct {
	path, rule string
}

// readLeaseCoversApprovals reports whether the presented lease replaces every
// approval a read still needs, one per path and rule. It does only when the
// lease was granted after approving each of those paths under that same rule.
// Otherwise the lease ends, so the read is approved again path by path and a
// new lease covers all of them; with fallback "approval" the caller asks for
// approval as usual, else the read is refused with read_lease_policy_changed.
func readLeaseCoversApprovals(
	ctx context.Context,
	operation string,
	needed []readLeaseRule,
) (bool, error) {
	gate := readLeaseGateFrom(ctx)
	if gate == nil || operation != "read" || len(needed) == 0 {
		return false, nil
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if gate.lease == nil {
		return false, nil
	}
	covered := true
	for _, need := range needed {
		if approved, ok := gate.lease.rules[need.path]; !ok || approved != need.rule {
			covered = false
			break
		}
	}
	if covered {
		return true, nil
	}
	gate.ended = "policy_changed"
	gate.lease = nil
	if gate.fallbackApproval {
		return false, nil
	}
	return false, errReadLeasePolicyChanged
}

// readLeaseStoredDeny ends the presented lease after a stored decision denied
// the read.
func readLeaseStoredDeny(ctx context.Context) {
	if gate := readLeaseGateFrom(ctx); gate != nil {
		gate.mu.Lock()
		if gate.lease != nil {
			gate.ended = "stored_deny"
			gate.lease = nil
		}
		gate.mu.Unlock()
	}
}

// readLeaseApprovalOffer returns the lease fields for an approval request and
// a note for its message, or nil when the read does not ask for a lease.
func readLeaseApprovalOffer(ctx context.Context) (map[string]any, string) {
	gate := readLeaseGateFrom(ctx)
	if gate == nil || gate.offerTTL <= 0 {
		return nil, ""
	}
	note := fmt.Sprintf(
		"Approving also lets the same caller repeat reads of this exact file "+
			"without asking again for up to %s.",
		gate.offerTTL,
	)
	return map[string]any{
		"lease_ttl_ms": gate.offerTTL.Milliseconds(),
		"lease_note":   note,
	}, note
}

// noteReadLeaseApproval records an approval that covered this read.
func noteReadLeaseApproval(ctx context.Context, approval readLeaseApproval) {
	if gate := readLeaseGateFrom(ctx); gate != nil {
		gate.mu.Lock()
		gate.approvals = append(gate.approvals, approval)
		gate.mu.Unlock()
	}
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
	// path and target are the request path and its symlink target resolved
	// before file policy was checked.
	path     string
	target   string
	targetOK bool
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

func readLeaseTTL(ttlMS int64) time.Duration {
	if ttlMS >= readLeaseMaxTTL.Milliseconds() {
		return readLeaseMaxTTL
	}
	return time.Duration(ttlMS) * time.Millisecond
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
		lane: readLeaseLaneFor(claim),
		gate: &readLeaseGate{
			fallbackApproval: lr.Fallback == readLeaseFallbackApproval,
			offerTTL:         readLeaseTTL(lr.TTLMS),
		},
	}
	if claim != nil {
		call.lifecycle = claim.lifecycle
	}
	// Resolve the path as the read itself does, so a lease on a /tmp path
	// names the session temporary directory a strict jail sees there.
	if rp, err := a.resolveSessionToolPath(sess, req.Path, req.Cwd); err == nil {
		call.path = rp.Real
		call.target, call.targetOK = resolvedLeaseTarget(rp.Real)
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
			call.gate.lease = lease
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
	if c.path == "" || c.path != lease.path {
		return readLeaseMismatch("path")
	}
	if c.targetOK && c.target != lease.target {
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

// policyEnded ends the presented lease if file policy ended it during this
// read, and returns the refusal to report when the read itself failed for
// that reason.
func (c *readLeaseCall) policyEnded(ctx context.Context, err error) *readLeaseRefusal {
	if c == nil || c.lease == nil {
		return nil
	}
	c.gate.mu.Lock()
	ended := c.gate.ended
	c.gate.mu.Unlock()
	if ended == "" {
		return nil
	}
	lease := c.lease
	c.lease = nil
	if c.app.readLeaseStore().end(lease) {
		c.app.auditReadLeaseEnd(ctx, lease, ended, c.actor)
	}
	var refusal *readLeaseRefusal
	if errors.As(err, &refusal) {
		return refusal
	}
	if ended == "policy_changed" {
		c.refused = errReadLeasePolicyChanged
	}
	return nil
}

// checkResolved confirms that the path file policy was checked for is the
// leased one. It writes the refusal and returns false otherwise.
func (c *readLeaseCall) checkResolved(
	ctx context.Context,
	w http.ResponseWriter,
	rp resolvedToolPath,
) bool {
	if c == nil {
		return true
	}
	c.policyEnded(ctx, nil)
	if c.lease == nil || rp.Real == c.lease.path {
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
func (c *readLeaseCall) finish(
	ctx context.Context,
	rp resolvedToolPath,
	f *os.File,
	result map[string]any,
) {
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
		info = c.grant(ctx, rp, f, result)
		if c.refused != nil {
			info["refused_code"] = c.refused.code
		}
	}
	result["lease"] = info
}

func notGranted(reason string) map[string]any {
	return map[string]any{"status": "not_granted", "reason": reason}
}

// openedTarget is the path of the file f, as the kernel names it.
func openedTarget(f *os.File) (string, error) {
	return os.Readlink(filepath.Join("/proc/self/fd", strconv.Itoa(int(f.Fd()))))
}

// readLeaseBeforeGrantHook runs after the read and before the grant checks.
// Tests use it to swap the file.
var readLeaseBeforeGrantHook = func() {}

func (c *readLeaseCall) grant(
	ctx context.Context,
	rp resolvedToolPath,
	f *os.File,
	result map[string]any,
) map[string]any {
	readLeaseBeforeGrantHook()
	c.gate.mu.Lock()
	approvals := append([]readLeaseApproval(nil), c.gate.approvals...)
	c.gate.mu.Unlock()
	if len(approvals) == 0 {
		return notGranted("approval_not_required")
	}
	// Only an approver who was told about the lease grants one. A stored
	// decision already answers repeated reads without asking.
	rules := make(map[string]string, len(approvals))
	approvalIDs := make([]string, 0, len(approvals))
	for _, approval := range approvals {
		if !approval.offered {
			return notGranted("stored_approval")
		}
		rules[approval.path] = approval.rule
		approvalIDs = append(approvalIDs, approval.id)
	}
	device, deviceOK := result["device"].(uint64)
	inode, inodeOK := result["inode"].(uint64)
	if !deviceOK || !inodeOK || rp.OutputArtifact {
		return notGranted("unsupported_file")
	}
	// The opened file must be the one the path resolved to when policy was
	// checked, and the path must still resolve to it; a symlink swapped in
	// between gets no lease.
	target, err := openedTarget(f)
	now, nowOK := resolvedLeaseTarget(rp.Real)
	if err != nil || rp.Real != c.path || target != rp.Target || target != c.target ||
		!nowOK || now != target {
		return notGranted("target_changed")
	}
	ttl := readLeaseTTL(c.req.TTLMS)
	lease, token, limit, err := c.app.readLeaseStore().grant(&readLease{
		sessionID: c.sessionID, sessionRef: c.session, lane: c.lane,
		path: rp.Real, target: target, identity: fileIdentity{device: device, inode: inode},
		rules: rules,
	}, ttl)
	if err != nil {
		return notGranted("internal_error")
	}
	if lease == nil {
		info := notGranted("lease_limit")
		info["limit"] = limit
		return info
	}
	c.app.watchReadLeaseRevocation(lease, c.lifecycle)
	expiresAt := lease.expiresAt.UTC().Format(time.RFC3339Nano)
	c.app.emitToolEvent(ctx, c.sessionID, "read_file_lease_granted", "read", rp.Virtual,
		c.actor, map[string]any{
			"lease_id":   lease.id,
			"lane":       lease.lane.name(),
			"real_path":  lease.path,
			"target":     lease.target,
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

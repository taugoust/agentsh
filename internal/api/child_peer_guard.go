package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
)

// The child peer guard identifies AgentSH-owned child processes by the kernel
// peer credentials of their Unix socket connection. A child Pi runs outside the
// command jail and knows the supervisor socket URL. Without this guard a child
// that leaves out X-AgentSH-Child-Capability is treated as the parent.
//
// A peer belongs to an active child capability record when
//   - it is the record's own process (exact PID),
//   - it is in the record's process group and the child leads that group, or
//   - the record's process is in the peer's PPID chain.
//
// Every match also requires the record's process to still carry its recorded
// start identity, so a reused PID never matches a stale record. A process group
// ID is not reused while the group has members, and a PPID always names a live
// parent, so the group and ancestry matches are safe against reuse too. Revoked
// records are ignored.
//
// The peer is pinned when its connection is accepted. Where the kernel offers
// SO_PEERPIDFD the pin holds a pidfd for the process that connected. After
// reading /proc the guard confirms through the pin that this process still
// exists. A peer that exited and left its PID to another process is then
// refused like a peer whose /proc entry is gone, instead of being judged as
// the new process. Kernels before 6.5 have no SO_PEERPIDFD, and there the
// guard goes by the PID alone.
//
// The guard fails closed. While any child record exists, a peer whose /proc
// entry cannot be read (it exited after connecting, or it is hidden) is
// refused. So is a pinned peer that no longer exists, and so is a peer with
// an unreadable ancestor that could hide a child above it. Other users'
// processes, such as sudo or a root sshd, are unreadable only when /proc is
// mounted with hidepid. Such an ancestor X, reached from the readable
// process Y just below it, cannot hide a child when
//   - X is an ancestor of this supervisor. Every child is below the
//     supervisor, so no child is X or above it.
//   - Y started before every child's process. A descendant is always
//     created after its ancestor, and reparenting only moves a process to an
//     older ancestor (a subreaper or init), so Y and everything above it,
//     X included, predate every child and are not below one.
// PID 1 ends the walk without being read. While a child is still being bound
// to its PID its start time is unknown, so such a peer waits for the binding,
// and gets 503 if it does not arrive. The parent Pi usually passes: its shell
// and terminal are older than every child it spawned, and root-owned
// ancestors such as sshd or login sit above them.
//
// Under hidepid the rule refuses some callers that are not children: any
// caller whose readable process just below a hidden ancestor started after a
// child. Examples are an operator CLI run from an ssh login made after a child
// spawned, or a parent Pi that re-attaches from a new login while children
// are still in their kill grace period. Without hidepid nothing is hidden and
// none of this applies.
//
// A peer below this supervisor that calls while a child is still being bound
// to its PID waits for the binding as well, and gets 503 if it does not
// arrive. The parent Pi is not a descendant of the supervisor (it starts the
// detached supervisor, not the other way round), so that wait does not apply
// to it. It can still wait for a binding under hidepid, when its hidden
// ancestor is not also the supervisor's.
//
// Known gaps: a descendant that leaves the child's group (setsid or setpgid)
// and is then reparented away from it (double fork) keeps no kernel link to the
// child. So does a descendant that outlives the child after its capability is
// revoked. Both are treated like any unrelated peer. Closing these needs a
// per-child cgroup or a child subreaper.

const (
	ctxKeyChildPeer ctxKey = "child_peer"

	toolErrorChildParentOnly = "child_parent_only"

	toolErrorChildCapabilityPending = "child_capability_pending"

	// childPeerMaxAncestors bounds the PPID walk for one request.
	childPeerMaxAncestors = 64
)

// childPeerReadyWait bounds the wait for a just-spawned child's capability.
// Tests shorten it.
var childPeerReadyWait = 5 * time.Second

var (
	errChildPeerMismatch = errors.New(
		"child capability does not belong to the calling child process",
	)
	errChildPeerUnidentified = errors.New(
		"the calling process could not be identified while child processes are active",
	)
	errChildPeerPending = errors.New(
		"a child process of this supervisor is still starting, retry the request",
	)
)

// childPeerIdentity is the child capability record a Unix peer belongs to.
type childPeerIdentity struct {
	digest    [32]byte
	sessionID string
	// exact is true when the peer is the record's own process.
	exact bool
}

type childPeerCandidate struct {
	digest        [32]byte
	sessionID     string
	pid           int
	pgid          int
	startIdentity string
	bootID        string
	stable        bool
	// start is the recorded process start in clock ticks since boot.
	start uint64
}

// processLineage is what the kernel reports about a peer's process tree.
type processLineage struct {
	pgid int
	// ancestors lists PPIDs, the direct parent first.
	ancestors []int
	// hidden is an ancestor that exists but cannot be read, which ended the
	// walk. It is the last entry of ancestors.
	hidden int
	// hiddenChildStart is the start time of the process just below hidden.
	hiddenChildStart uint64
}

type childPeerAccess uint8

const (
	// childPeerRefuse marks parent-only endpoints. This is the default for
	// any endpoint not listed below, so new endpoints are covered.
	childPeerRefuse childPeerAccess = iota
	// childPeerAllow marks endpoints a child may call. They have no lane
	// concept and act only on the child's own session.
	childPeerAllow
	// childPeerAttribute marks endpoints whose handler attributes the request
	// to the child's lane, even when the header is missing. Both kinds pass
	// the child's identity on, so a lane-aware handler never sees the parent.
	childPeerAttribute
)

type childPeerRoute struct {
	method  string
	pattern []string
	access  childPeerAccess
}

func newChildPeerRoute(method, pattern string, access childPeerAccess) childPeerRoute {
	return childPeerRoute{method: method, pattern: strings.Split(pattern, "/"), access: access}
}

// childPeerRoutes lists every endpoint a known child may reach, relative to
// /api/v1. {id} is the session ID and must name the child's own session.
var childPeerRoutes = []childPeerRoute{
	// Pi probes these while it attaches. They are read-only.
	newChildPeerRoute(http.MethodGet, "detached/status", childPeerAllow),
	newChildPeerRoute(http.MethodGet, "sessions/{id}", childPeerAllow),
	newChildPeerRoute(http.MethodGet, "sessions/{id}/network-enforcement", childPeerAllow),
	// A child's direnv import belongs to its lane and reaches only its own
	// commands, never the parent's or another child's.
	newChildPeerRoute(http.MethodPost, "sessions/{id}/tools/refresh_direnv", childPeerAttribute),
	// File tools act in the child's lane. A read lease belongs to the lane
	// that was granted it, so a child can neither use nor release the
	// parent's leases or another child's.
	newChildPeerRoute(http.MethodPost, "sessions/{id}/tools/read_file", childPeerAttribute),
	newChildPeerRoute(
		http.MethodPost,
		"sessions/{id}/tools/release_read_lease",
		childPeerAttribute,
	),
	newChildPeerRoute(http.MethodPost, "sessions/{id}/tools/write_file", childPeerAttribute),
	newChildPeerRoute(http.MethodPost, "sessions/{id}/tools/edit_file", childPeerAttribute),
	// The handler authenticates its own delegation token.
	newChildPeerRoute(
		http.MethodPost,
		"sessions/{id}/tools/request_guest_egress_approval",
		childPeerAllow,
	),
	// Commands run in the child's lane. A child controls only its own requests.
	newChildPeerRoute(http.MethodPost, "sessions/{id}/tools/exec_bash", childPeerAttribute),
	newChildPeerRoute(
		http.MethodPost,
		"sessions/{id}/tools/exec_bash/{request}/cancel",
		childPeerAttribute,
	),
	newChildPeerRoute(
		http.MethodPost,
		"sessions/{id}/tools/exec_bash/{request}/signal",
		childPeerAttribute,
	),
	// Approvals carry the child's lane, whatever its actor says.
	newChildPeerRoute(http.MethodPost, "sessions/{id}/tools/request_approval", childPeerAttribute),
	// Nested subagents start at the child's recorded depth, and a child
	// cancels only the spawn requests it made.
	newChildPeerRoute(http.MethodPost, "sessions/{id}/tools/spawn_subagent", childPeerAttribute),
	newChildPeerRoute(
		http.MethodPost,
		"sessions/{id}/tools/spawn_subagent/{request}/cancel",
		childPeerAttribute,
	),
	// The handler still requires the header with process-group binding.
	newChildPeerRoute(
		http.MethodPost,
		"sessions/{id}/tools/request_draft_landing_approval",
		childPeerAttribute,
	),
	newChildPeerRoute(
		http.MethodPost,
		"sessions/{id}/tools/request_draft_publication_approval",
		childPeerAttribute,
	),
}

// childPeerRouteAccess classifies a request path the way chi routes it.
func childPeerRouteAccess(r *http.Request) (childPeerAccess, string) {
	if r == nil || r.URL == nil {
		return childPeerRefuse, ""
	}
	path := r.URL.RawPath
	if path == "" {
		path = r.URL.Path
	}
	rest, ok := strings.CutPrefix(path, "/api/v1/")
	if !ok {
		return childPeerRefuse, ""
	}
	segments := strings.Split(rest, "/")
	for _, route := range childPeerRoutes {
		if route.method != r.Method || len(route.pattern) != len(segments) {
			continue
		}
		sessionID, matched := "", true
		for i, part := range route.pattern {
			switch {
			case strings.HasPrefix(part, "{"):
				if segments[i] == "" {
					matched = false
				}
				if part == "{id}" {
					sessionID = segments[i]
				}
			case part != segments[i]:
				matched = false
			}
			if !matched {
				break
			}
		}
		if matched {
			return route.access, sessionID
		}
	}
	return childPeerRefuse, ""
}

// childPeerGuard keeps known child processes from acting as the parent on any
// Unix socket endpoint. Requests from the parent and from unrelated peers pass
// through unchanged.
func (a *App) childPeerGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a == nil || !isUnixSocketRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if a.guardChildCapabilityHeader(w, r, next) {
			return
		}
		peer := unixHTTPPeerFromRequest(r)
		if !peer.Supported || peer.PID <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		matches, err := a.childPeerMatches(r.Context(), peer)
		if err != nil {
			writeChildPeerLookupError(w, err)
			return
		}
		if len(matches) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		access, sessionID := childPeerRouteAccess(r)
		if access == childPeerRefuse {
			writeToolDomainError(
				w,
				http.StatusForbidden,
				toolErrorChildParentOnly,
				"this endpoint is reserved for the parent agent",
				"",
				nil,
			)
			return
		}
		identity, err := selectChildPeerIdentity(r, matches)
		if err == nil && sessionID != "" && sessionID != identity.sessionID {
			err = errChildPeerMismatch
		}
		if err != nil {
			writeToolDomainError(
				w,
				http.StatusForbidden,
				toolErrorChildCapabilityInvalid,
				err.Error(),
				"",
				err,
			)
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyChildPeer, identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *App) guardChildCapabilityHeader(
	w http.ResponseWriter,
	r *http.Request,
	next http.Handler,
) bool {
	values := r.Header.Values(childCapabilityHeader)
	if len(values) == 0 {
		return false
	}
	deny := func(message string) bool {
		writeToolDomainError(
			w,
			http.StatusForbidden,
			toolErrorChildCapabilityInvalid,
			message,
			"",
			errChildCapabilityInvalid,
		)
		return true
	}
	if len(values) != 1 || strings.TrimSpace(values[0]) != values[0] {
		return deny("child capability header is ambiguous")
	}
	digest, err := parseChildCapabilityToken(values[0])
	if err != nil {
		return deny("child capability header is invalid")
	}
	a.childCapabilityMu.Lock()
	record := a.childCapabilities[digest]
	known := record != nil
	remote := known && record.remote
	a.childCapabilityMu.Unlock()
	if !known {
		return deny("child capability is unknown or revoked")
	}
	if !remote {
		return false
	}
	access, routeSessionID := childPeerRouteAccess(r)
	if access == childPeerRefuse || strings.Contains(r.URL.Path, "/tools/spawn_subagent") {
		writeToolDomainError(
			w,
			http.StatusForbidden,
			toolErrorChildParentOnly,
			"this endpoint is reserved for the parent agent",
			"",
			errChildCapabilityInvalid,
		)
		return true
	}
	sessionID := routeSessionID
	if sessionID == "" {
		if a.detachedRuntime == nil {
			writeToolDomainError(
				w,
				http.StatusForbidden,
				toolErrorChildCapabilityInvalid,
				"remote child capability session is unavailable",
				"",
				errChildCapabilityInvalid,
			)
			return true
		}
		sessionID = a.detachedRuntime.Metadata().SessionID
	}
	claim, err := a.authenticateChildCapability(r.Context(), r, sessionID)
	if err == nil && (claim == nil || !claim.remote || claim.digest != digest) {
		err = errChildCapabilityInvalid
	}
	if err == nil && routeSessionID != "" && routeSessionID != claim.sessionID {
		err = errChildCapabilityInvalid
	}
	if err == nil {
		err = claim.validate()
	}
	if err != nil {
		writeToolDomainError(
			w,
			http.StatusForbidden,
			toolErrorChildCapabilityInvalid,
			err.Error(),
			"",
			err,
		)
		return true
	}
	identity := childPeerIdentity{
		digest: claim.digest, sessionID: claim.sessionID, exact: true,
	}
	ctx := context.WithValue(r.Context(), ctxKeyChildPeer, identity)
	next.ServeHTTP(w, r.WithContext(ctx))
	return true
}

func writeChildPeerLookupError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errChildPeerUnidentified):
		writeToolDomainError(
			w, http.StatusForbidden, toolErrorChildCapabilityInvalid, err.Error(), "", err,
		)
	case errors.Is(err, errChildPeerPending):
		writeToolDomainError(
			w, http.StatusServiceUnavailable, toolErrorChildCapabilityPending, err.Error(), "", err,
		)
	default:
		writeToolDomainError(
			w,
			http.StatusRequestTimeout,
			toolErrorChildCapabilityInvalid,
			"child capability lookup was cancelled",
			"",
			err,
		)
	}
}

// selectChildPeerIdentity picks the record a known child acts for. A header
// must name one of the records the peer belongs to. Without a header the peer
// must belong to exactly one record.
func selectChildPeerIdentity(
	r *http.Request,
	matches []childPeerIdentity,
) (childPeerIdentity, error) {
	token := strings.TrimSpace(r.Header.Get(childCapabilityHeader))
	if token == "" {
		if len(matches) != 1 {
			return childPeerIdentity{}, errors.New(
				"the calling process belongs to several child capabilities, " +
					"send " + childCapabilityHeader,
			)
		}
		return matches[0], nil
	}
	digest, err := parseChildCapabilityToken(token)
	if err != nil {
		return childPeerIdentity{}, err
	}
	for _, match := range matches {
		if match.digest == digest {
			return match, nil
		}
	}
	return childPeerIdentity{}, errChildPeerMismatch
}

func childPeerIdentityFromRequest(r *http.Request) (childPeerIdentity, bool) {
	if r == nil {
		return childPeerIdentity{}, false
	}
	identity, ok := r.Context().Value(ctxKeyChildPeer).(childPeerIdentity)
	return identity, ok
}

// childPeerMatches returns the active child capability records peer belongs
// to.
func (a *App) childPeerMatches(
	ctx context.Context,
	peer unixHTTPPeer,
) ([]childPeerIdentity, error) {
	peerPID := peer.PID
	deadline := time.Now().Add(childPeerReadyWait)
	for {
		candidates, pending := a.childPeerCandidates()
		if len(candidates) == 0 && len(pending) == 0 {
			return nil, nil
		}
		lineage, ok := readProcessLineage(peerPID, childPeerMaxAncestors)
		if !ok {
			return nil, errChildPeerUnidentified
		}
		// The PID is not reused while the pinned process exists, even as a
		// zombie. So if it still exists now, everything read above about
		// peerPID belongs to it.
		if peer.pinnedPeerGone() {
			return nil, errChildPeerUnidentified
		}
		// A child is started before its capability is bound to its PID. Any
		// process below this supervisor that calls in that window, including
		// one forked by a launcher, waits for the binding instead of passing
		// as the parent.
		if len(pending) > 0 && slices.Contains(lineage.ancestors, os.Getpid()) {
			if err := waitChildCapabilitiesReady(ctx, pending, deadline); err != nil {
				return nil, err
			}
			continue
		}
		matches := matchChildPeer(candidates, peerPID, lineage)
		if len(matches) > 0 || lineage.hidden == 0 || isSupervisorAncestor(lineage.hidden) {
			return matches, nil
		}
		// The hidden ancestor may hide a child unless the process below it
		// predates every child. A pending child's start is not known yet.
		if len(pending) > 0 {
			if err := waitChildCapabilitiesReady(ctx, pending, deadline); err != nil {
				return nil, err
			}
			continue
		}
		if startedBeforeEveryChild(lineage.hiddenChildStart, candidates) {
			return nil, nil
		}
		return nil, errChildPeerUnidentified
	}
}

// isSupervisorAncestor reports whether pid is in this supervisor's own PPID
// chain, including an ancestor that is hidden from it.
func isSupervisorAncestor(pid int) bool {
	own, ok := readProcessLineage(os.Getpid(), childPeerMaxAncestors)
	return ok && slices.Contains(own.ancestors, pid)
}

// startedBeforeEveryChild reports whether a process that started at start
// (clock ticks since boot) is older than every child's process. Equal ticks
// do not count as older.
func startedBeforeEveryChild(start uint64, candidates []childPeerCandidate) bool {
	if start == 0 {
		return false
	}
	for _, candidate := range candidates {
		if !candidate.stable || candidate.start == 0 || start >= candidate.start {
			return false
		}
	}
	return true
}

func (a *App) childPeerCandidates() ([]childPeerCandidate, []chan struct{}) {
	a.childCapabilityMu.Lock()
	defer a.childCapabilityMu.Unlock()
	a.pruneRevokedChildCapabilitiesLocked(time.Now())
	var candidates []childPeerCandidate
	var pending []chan struct{}
	for digest, record := range a.childCapabilities {
		switch {
		case record == nil || record.revoked || record.remote:
		case !record.active:
			pending = append(pending, record.ready)
		default:
			start, _ := strconv.ParseUint(record.processStartIdentity, 10, 64)
			candidates = append(candidates, childPeerCandidate{
				digest: digest, sessionID: record.sessionID,
				pid: record.pid, pgid: record.pgid,
				startIdentity: record.processStartIdentity, bootID: record.bootID,
				stable: record.stableProcessIdentity, start: start,
			})
		}
	}
	return candidates, pending
}

// waitChildCapabilitiesReady waits until every pending record is bound or
// revoked. It fails with errChildPeerPending at the deadline.
func waitChildCapabilitiesReady(
	ctx context.Context,
	pending []chan struct{},
	deadline time.Time,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for _, ready := range pending {
		select {
		case <-ready:
		case <-timer.C:
			return errChildPeerPending
		case <-ctx.Done():
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			return ctx.Err()
		}
	}
	return nil
}

func matchChildPeer(
	candidates []childPeerCandidate,
	peerPID int,
	lineage processLineage,
) []childPeerIdentity {
	var matches []childPeerIdentity
	for _, candidate := range candidates {
		exact := peerPID == candidate.pid
		related := exact
		// Without a stable identity a reused PID cannot be told apart, so
		// only the exact process matches.
		if candidate.stable && !related {
			// Only a group the child leads is its own. A child that shares
			// its parent's group must not capture that group.
			inGroup := candidate.pgid == candidate.pid && lineage.pgid == candidate.pgid
			related = inGroup || slices.Contains(lineage.ancestors, candidate.pid)
		}
		if !related {
			continue
		}
		if candidate.stable && !detached.ProcessIdentityMatches(
			candidate.pid, candidate.startIdentity, candidate.bootID,
		) {
			continue
		}
		matches = append(matches, childPeerIdentity{
			digest: candidate.digest, sessionID: candidate.sessionID, exact: exact,
		})
	}
	return matches
}

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
	"github.com/agentsh/agentsh/pkg/types"
)

type readLeaseFixture struct {
	app       *App
	sess      *session.Session
	handler   http.Handler
	workspace string
	path      string
	// approve answers pending approvals; deny when false.
	approve atomic.Bool
	// clock is added to the lease store's clock.
	clock atomic.Int64
	// pending lists the approval requests answered, in order.
	pending []approvals.Request
	// beforeAnswer runs before each approval is answered.
	beforeAnswer func()
}

func newReadLeaseFixture(t *testing.T) *readLeaseFixture {
	t.Helper()
	st := newSQLiteStore(t)
	sessions := session.NewManager(10)
	workspace := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(workspace, "default")
	if err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, sessions, composite.New(st, st))
	app.approvals = approvals.New("api", 5*time.Second, nil)
	f := &readLeaseFixture{
		app: app, sess: sess, handler: MarkUnixSocketRequests(app.Router()),
		workspace: workspace, path: filepath.Join(workspace, "watched.log"),
	}
	f.approve.Store(true)
	app.readLeaseStore().now = func() time.Time {
		return time.Now().Add(time.Duration(f.clock.Load()))
	}
	if err := os.WriteFile(f.path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.setPolicy(t, "approve")
	return f
}

// setPolicy makes reads of watched.log need the given decision.
func (f *readLeaseFixture) setPolicy(t *testing.T, decision string) {
	t.Helper()
	f.setPolicyRule(t, "watched-"+decision, decision)
}

// setPolicyRule makes reads of watched.log need decision under rule.
func (f *readLeaseFixture) setPolicyRule(t *testing.T, rule, decision string) {
	t.Helper()
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "read-lease",
		FileRules: []policy.FileRule{
			{
				Name:       rule,
				Paths:      []string{"/**/watched.log"},
				Operations: []string{"read"},
				Decision:   decision,
			},
			{
				Name:       "allow-all",
				Paths:      []string{"/**"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
		},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.app.SwapPolicy(engine)
}

// call serves one request and answers its approvals. It returns the response
// and the number of approvals the request raised.
func (f *readLeaseFixture) call(
	t *testing.T,
	sessionID, tool, body string,
	header map[string]string,
) (*httptest.ResponseRecorder, int) {
	t.Helper()
	return f.callAs(t, os.Getpid(), sessionID, tool, body, header)
}

// callAs is call from the process peer, such as a child's.
func (f *readLeaseFixture) callAs(
	t *testing.T,
	peer int,
	sessionID, tool, body string,
	header map[string]string,
) (*httptest.ResponseRecorder, int) {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.serveAs(peer, sessionID, tool, body, header) }()
	raised := 0
	deadline := time.After(5 * time.Second)
	for {
		select {
		case rec := <-done:
			return rec, raised
		case <-deadline:
			t.Fatal("request did not finish")
		case <-time.After(2 * time.Millisecond):
			for _, pending := range f.app.approvals.ListPendingForSession(sessionID) {
				if f.beforeAnswer != nil {
					f.beforeAnswer()
				}
				f.pending = append(f.pending, pending)
				if f.app.approvals.Resolve(pending.ID, f.approve.Load(), "test") {
					raised++
				}
			}
		}
	}
}

// serve serves one request without answering approvals.
func (f *readLeaseFixture) serve(
	sessionID, tool, body string,
	header map[string]string,
) *httptest.ResponseRecorder {
	return f.serveAs(os.Getpid(), sessionID, tool, body, header)
}

// serveAs is serve from the process peer.
func (f *readLeaseFixture) serveAs(
	peer int,
	sessionID, tool, body string,
	header map[string]string,
) *httptest.ResponseRecorder {
	ctx := context.WithValue(
		context.Background(),
		ctxKeyUnixPeer,
		unixHTTPPeer{PID: peer, Supported: true},
	)
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+sessionID+"/tools/"+tool,
		strings.NewReader(body),
	).WithContext(ctx)
	for key, value := range header {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func (f *readLeaseFixture) read(
	t *testing.T,
	body string,
	header map[string]string,
) (*httptest.ResponseRecorder, int) {
	t.Helper()
	return f.call(t, f.sess.ID, "read_file", body, header)
}

func (f *readLeaseFixture) readAs(
	t *testing.T,
	peer int,
	body string,
	header map[string]string,
) (*httptest.ResponseRecorder, int) {
	t.Helper()
	return f.callAs(t, peer, f.sess.ID, "read_file", body, header)
}

// startChild starts a stand-in child process with an active capability for
// lane and returns its PID and capability.
func (f *readLeaseFixture) startChild(
	t *testing.T,
	lane string,
) (int, *childCapabilityHandle) {
	t.Helper()
	child := exec.Command("sleep", "30")
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	pid := child.Process.Pid
	handle, err := f.app.mintChildCapability(f.sess.ID, lane, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.app.activateChildCapability(handle, pid, pid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.app.revokeChildCapability(handle, errChildCapabilityRevoked) })
	return pid, handle
}

func leaseBody(path, lease string) string {
	return fmt.Sprintf(`{"path":%q,"byte_offset":0,"lease":%s}`, path, lease)
}

func tokenLease(token, fallback string) string {
	return fmt.Sprintf(`{"token":%q,"fallback":%q}`, token, fallback)
}

func leaseInfo(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("read_file status = %d body = %s", rec.Code, rec.Body.String())
	}
	result := resultMap(t, decodeToolResponse(t, rec.Body.Bytes()))
	info, _ := result["lease"].(map[string]any)
	if info == nil {
		t.Fatalf("no lease in result: %s", rec.Body.String())
	}
	return info
}

// grant performs an approved read that asks for a lease and returns its token.
func (f *readLeaseFixture) grant(t *testing.T, header map[string]string) string {
	t.Helper()
	rec, raised := f.read(t, leaseBody("watched.log", `{"ttl_ms":60000}`), header)
	info := leaseInfo(t, rec)
	token, _ := info["token"].(string)
	if raised != 1 || info["status"] != "granted" || token == "" ||
		info["ttl_ms"] != float64(60000) {
		t.Fatalf("grant raised %d approvals, lease = %#v", raised, info)
	}
	return token
}

func expectLeaseRefusal(t *testing.T, rec *httptest.ResponseRecorder, raised int, code string) {
	t.Helper()
	response := decodeToolResponse(t, rec.Body.Bytes())
	if rec.Code != http.StatusForbidden || response.OK || response.Code != code ||
		response.Result != nil || raised != 0 {
		t.Fatalf("want %s, got status %d raised %d body %s",
			code, rec.Code, raised, rec.Body.String())
	}
}

func (f *readLeaseFixture) leaseCount() int {
	store := f.app.readLeaseStore()
	store.mu.Lock()
	defer store.mu.Unlock()
	return len(store.leases)
}

func (f *readLeaseFixture) events(t *testing.T, eventType string) []types.Event {
	t.Helper()
	events, err := f.app.store.QueryEvents(context.Background(), types.EventQuery{
		SessionID: f.sess.ID, Types: []string{eventType}, Limit: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestReadFileLease_GrantAndReuseSkipsApproval(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)

	for i := 0; i < 3; i++ {
		rec, raised := f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
		info := leaseInfo(t, rec)
		if raised != 0 || info["status"] != "used" || info["token"] != nil {
			t.Fatalf("reuse raised %d approvals, lease = %#v", raised, info)
		}
		result := resultMap(t, decodeToolResponse(t, rec.Body.Bytes()))
		if got := byteRangeContent(t, result); got != "0123456789" {
			t.Fatalf("content = %q", got)
		}
	}
	// Without the lease the read still needs approval.
	if _, raised := f.read(t, `{"path":"watched.log","byte_offset":0}`, nil); raised != 1 {
		t.Fatalf("read without lease raised %d approvals", raised)
	}
	granted := f.events(t, "read_file_lease_granted")
	if len(granted) != 1 || granted[0].Fields["real_path"] != f.path ||
		granted[0].Fields["lane"] != "parent" {
		t.Fatalf("grant events = %#v", granted)
	}
	if approvalIDs, _ := granted[0].Fields["approvals"].([]any); len(approvalIDs) != 1 {
		t.Fatalf("grant approvals = %#v", granted[0].Fields["approvals"])
	}
	if used := f.events(t, "read_file_lease_used"); len(used) != 3 {
		t.Fatalf("lease used events = %d", len(used))
	}
}

func (f *readLeaseFixture) storeScoped(t *testing.T, approved bool) {
	t.Helper()
	scope, ok := fileApprovalScope("read", f.path, "watched-approve")
	if !ok {
		t.Fatal("no approval scope")
	}
	if !f.app.approvals.SetScoped(
		context.Background(), f.sess.ID, "", scope, approved, "", "",
	) {
		t.Fatal("SetScoped failed")
	}
}

// A stored decision was never shown the lease, so it grants none; it already
// answers repeated reads without asking.
func TestReadFileLease_StoredApprovalDoesNotGrant(t *testing.T) {
	f := newReadLeaseFixture(t)
	f.storeScoped(t, true)
	rec, raised := f.read(t, leaseBody("watched.log", `{"ttl_ms":1000}`), nil)
	if info := leaseInfo(t, rec); raised != 0 || info["status"] != "not_granted" ||
		info["reason"] != "stored_approval" || info["token"] != nil {
		t.Fatalf("stored approval raised %d, lease = %#v", raised, info)
	}
	if f.leaseCount() != 0 {
		t.Fatal("stored approval granted a lease")
	}
}

// The approval request tells the approver how long the lease lasts.
func TestReadFileLease_ApprovalShowsLease(t *testing.T) {
	f := newReadLeaseFixture(t)
	f.grant(t, nil)
	if len(f.pending) != 1 {
		t.Fatalf("pending = %#v", f.pending)
	}
	request := f.pending[0]
	note, _ := request.Fields["lease_note"].(string)
	if request.Fields["lease_ttl_ms"] != int64(60000) ||
		!strings.Contains(note, "repeat reads of this exact file") ||
		!strings.Contains(note, "1m0s") || !strings.Contains(request.Message, note) {
		t.Fatalf("approval request = %#v", request)
	}

	// A read that asks for no lease offers none.
	f.read(t, `{"path":"watched.log","byte_offset":0}`, nil)
	if len(f.pending) != 2 || f.pending[1].Fields["lease_ttl_ms"] != nil ||
		strings.Contains(f.pending[1].Message, "repeat reads") {
		t.Fatalf("plain approval request = %#v", f.pending[1])
	}
}

func TestReadFileLease_NotGrantedWithoutApproval(t *testing.T) {
	f := newReadLeaseFixture(t)
	f.setPolicy(t, "allow")
	rec, _ := f.read(t, leaseBody("watched.log", `{"ttl_ms":1000}`), nil)
	if info := leaseInfo(t, rec); info["status"] != "not_granted" ||
		info["reason"] != "approval_not_required" || info["token"] != nil {
		t.Fatalf("lease = %#v", info)
	}
	if f.leaseCount() != 0 {
		t.Fatal("lease stored without approval")
	}

	// A denied approval grants nothing.
	f.setPolicy(t, "approve")
	f.approve.Store(false)
	rec, raised := f.read(t, leaseBody("watched.log", `{"ttl_ms":1000}`), nil)
	if rec.Code != http.StatusForbidden || raised != 1 || f.leaseCount() != 0 {
		t.Fatalf("denied grant = %d raised %d body %s", rec.Code, raised, rec.Body.String())
	}
}

func TestReadFileLease_TTLIsBounded(t *testing.T) {
	f := newReadLeaseFixture(t)
	rec, _ := f.read(t, leaseBody("watched.log", `{"ttl_ms":999999999999}`), nil)
	if info := leaseInfo(t, rec); info["ttl_ms"] != float64(readLeaseMaxTTL.Milliseconds()) {
		t.Fatalf("lease = %#v", info)
	}
}

func TestReadFileLease_PolicyDenyStillApplies(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	f.setPolicy(t, "deny")
	rec, raised := f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	response := decodeToolResponse(t, rec.Body.Bytes())
	if rec.Code != http.StatusForbidden || response.Code != toolErrorPolicyDenied ||
		response.Result != nil || raised != 0 {
		t.Fatalf("deny with lease = %d raised %d body %s", rec.Code, raised, rec.Body.String())
	}
}

func TestReadFileLease_IdentityChangeEndsLease(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	if err := os.Rename(f.path, f.path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path, []byte("new secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, raised := f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	response := decodeToolResponse(t, rec.Body.Bytes())
	if rec.Code != http.StatusConflict || response.Code != toolErrorFileIdentityChanged ||
		raised != 0 || strings.Contains(rec.Body.String(), "content") {
		t.Fatalf("rotated read = %d raised %d body %s", rec.Code, raised, rec.Body.String())
	}
	rec, raised = f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseInvalid)
	if ended := f.events(t, "read_file_lease_ended"); len(ended) != 1 ||
		ended[0].Fields["reason"] != "file_identity_changed" {
		t.Fatalf("ended events = %#v", ended)
	}

	// A wrong expected identity is refused without ending a lease.
	token = f.grant(t, nil)
	device, inode := rawStatIdentity(t, f.path)
	body := fmt.Sprintf(
		`{"path":"watched.log","byte_offset":0,"expect_device":%d,"expect_inode":%d,"lease":%s}`,
		device, inode+1, tokenLease(token, ""),
	)
	rec, raised = f.read(t, body, nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseMismatch)
	if f.leaseCount() != 1 {
		t.Fatal("identity mismatch ended the lease")
	}
}

func TestReadFileLease_PathMismatchAndFallback(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	other := filepath.Join(f.workspace, "other", "watched.log")
	if err := os.MkdirAll(filepath.Dir(other), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, raised := f.read(t, leaseBody("other/watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseMismatch)

	// fallback "approval" takes the normal approval path and can grant anew.
	rec, raised = f.read(
		t,
		leaseBody("other/watched.log", fmt.Sprintf(
			`{"token":%q,"fallback":"approval","ttl_ms":1000}`, token,
		)),
		nil,
	)
	info := leaseInfo(t, rec)
	if raised != 1 || info["status"] != "granted" || info["token"] == token ||
		info["refused_code"] != toolErrorReadLeaseMismatch {
		t.Fatalf("fallback raised %d, lease = %#v", raised, info)
	}
	rec, raised = f.read(t, leaseBody("watched.log", tokenLease("bogus", "approval")), nil)
	info = leaseInfo(t, rec)
	if raised != 1 || info["status"] != "refused" || info["code"] != toolErrorReadLeaseInvalid {
		t.Fatalf("fallback without ttl raised %d, lease = %#v", raised, info)
	}
}

func TestReadFileLease_Expiry(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	f.clock.Store(int64(time.Minute + time.Second))
	rec, raised := f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseExpired)
	rec, raised = f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseInvalid)
}

func TestReadFileLease_Release(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	body := fmt.Sprintf(`{"token":%q}`, token)
	for _, want := range []bool{true, false} {
		rec, _ := f.call(t, f.sess.ID, "release_read_lease", body, nil)
		result := resultMap(t, decodeToolResponse(t, rec.Body.Bytes()))
		if rec.Code != http.StatusOK || result["released"] != want {
			t.Fatalf("release = %d %s, want released %v", rec.Code, rec.Body.String(), want)
		}
	}
	rec, raised := f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseInvalid)
}

func TestReadFileLease_CrossSessionRefused(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	otherWorkspace := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(otherWorkspace, 0o755); err != nil {
		t.Fatal(err)
	}
	other, err := f.app.sessions.Create(otherWorkspace, "default")
	if err != nil {
		t.Fatal(err)
	}
	rec, raised := f.call(t, other.ID, "read_file",
		leaseBody("watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseMismatch)
	rec, _ = f.call(t, other.ID, "release_read_lease", fmt.Sprintf(`{"token":%q}`, token), nil)
	expectLeaseRefusal(t, rec, 0, toolErrorReadLeaseMismatch)
	if f.leaseCount() != 1 {
		t.Fatal("cross-session use ended the lease")
	}
}

func TestReadFileLease_CrossLaneRefusedAndRevocationEnds(t *testing.T) {
	f := newReadLeaseFixture(t)
	// Each child is its own process, as a child Pi is. A header-less request
	// from a child is attributed to its lane by the child peer guard.
	childPID, child := f.startChild(t, "lane-a")
	childHeader := map[string]string{childCapabilityHeader: child.token}
	otherPID, other := f.startChild(t, "lane-b")
	otherHeader := map[string]string{childCapabilityHeader: other.token}
	parentPID := os.Getpid()

	parentToken := f.grant(t, nil)
	rec, raised := f.readAs(t, childPID, leaseBody("watched.log", `{"ttl_ms":60000}`),
		childHeader)
	childToken, _ := leaseInfo(t, rec)["token"].(string)
	if raised != 1 || childToken == "" {
		t.Fatalf("child grant raised %d approvals: %s", raised, rec.Body.String())
	}
	for _, tc := range []struct {
		name   string
		token  string
		peer   int
		header map[string]string
	}{
		{"child with header uses parent lease", parentToken, childPID, childHeader},
		{"header-less child uses parent lease", parentToken, childPID, nil},
		{"parent uses child lease", childToken, parentPID, nil},
		{"other child uses child lease", childToken, otherPID, otherHeader},
		{"header-less other child uses child lease", childToken, otherPID, nil},
	} {
		rec, raised := f.readAs(t, tc.peer, leaseBody("watched.log", tokenLease(tc.token, "")),
			tc.header)
		if response := decodeToolResponse(t, rec.Body.Bytes()); rec.Code !=
			http.StatusForbidden || response.Code != toolErrorReadLeaseMismatch || raised != 0 {
			t.Fatalf("%s = %d raised %d %s", tc.name, rec.Code, raised, rec.Body.String())
		}
	}
	// Neither the parent nor another child can release the child's lease.
	release := fmt.Sprintf(`{"token":%q}`, childToken)
	for _, peer := range []int{otherPID, parentPID} {
		rec, _ := f.callAs(t, peer, f.sess.ID, "release_read_lease", release, nil)
		expectLeaseRefusal(t, rec, 0, toolErrorReadLeaseMismatch)
	}
	for _, header := range []map[string]string{childHeader, nil} {
		rec, raised := f.readAs(t, childPID,
			leaseBody("watched.log", tokenLease(childToken, "")), header)
		if info := leaseInfo(t, rec); raised != 0 || info["status"] != "used" {
			t.Fatalf("child reuse raised %d, lease = %#v", raised, info)
		}
	}

	f.app.revokeChildCapability(child, errChildCapabilityRevoked)
	deadline := time.Now().Add(3 * time.Second)
	for f.leaseCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("revocation left %d leases", f.leaseCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
	rec, _ = f.readAs(t, childPID, leaseBody("watched.log", tokenLease(childToken, "")),
		childHeader)
	if response := decodeToolResponse(t, rec.Body.Bytes()); rec.Code != http.StatusForbidden ||
		response.Code != toolErrorChildCapabilityRevoked {
		t.Fatalf("revoked child read = %d %s", rec.Code, rec.Body.String())
	}
	// The parent lease survives the child's revocation.
	rec, raised = f.read(t, leaseBody("watched.log", tokenLease(parentToken, "")), nil)
	if info := leaseInfo(t, rec); raised != 0 || info["status"] != "used" {
		t.Fatalf("parent reuse raised %d, lease = %#v", raised, info)
	}
}

func TestReadFileLease_SessionTeardownEndsLeases(t *testing.T) {
	f := newReadLeaseFixture(t)
	f.grant(t, nil)
	f.grant(t, nil)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, httptest.NewRequest(
		http.MethodDelete, "/api/v1/sessions/"+f.sess.ID, nil,
	))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("destroy = %d %s", rec.Code, rec.Body.String())
	}
	if n := f.leaseCount(); n != 0 {
		t.Fatalf("teardown left %d leases", n)
	}
}

func TestReadFileLease_TokenNotLogged(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(
		&logs,
		&slog.HandlerOptions{Level: slog.LevelDebug},
	)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	f.read(t, leaseBody("other.log", tokenLease(token, "")), nil)
	f.call(t, f.sess.ID, "release_read_lease", fmt.Sprintf(`{"token":%q}`, token), nil)

	events, err := f.app.store.QueryEvents(context.Background(), types.EventQuery{
		SessionID: f.sess.ID, Limit: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || !strings.Contains(string(encoded), "read_file_lease_granted") {
		t.Fatalf("no lease events recorded: %s", encoded)
	}
	if strings.Contains(string(encoded), token) || strings.Contains(logs.String(), token) {
		t.Fatal("lease token was logged")
	}
}

func TestReadFileLease_RejectsInvalidRequests(t *testing.T) {
	f := newReadLeaseFixture(t)
	for _, body := range []string{
		`{"path":"watched.log","lease":{"ttl_ms":1000}}`,
		leaseBody("watched.log", `{}`),
		leaseBody("watched.log", `{"ttl_ms":-1}`),
		leaseBody("watched.log", `{"token":"x","fallback":"sometimes"}`),
	} {
		rec, raised := f.read(t, body, nil)
		response := decodeToolResponse(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || response.Code != toolErrorInvalidRequest ||
			raised != 0 {
			t.Fatalf("%s: status = %d body = %s", body, rec.Code, rec.Body.String())
		}
	}
}

// A stored deny made after the grant refuses the read and ends the lease.
func TestReadFileLease_StoredDenyEndsLease(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	f.storeScoped(t, false)
	rec, raised := f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	response := decodeToolResponse(t, rec.Body.Bytes())
	if rec.Code != http.StatusForbidden || response.Code != toolErrorApprovalDenied ||
		response.Result != nil || raised != 0 {
		t.Fatalf("stored deny = %d raised %d body %s", rec.Code, raised, rec.Body.String())
	}
	if f.leaseCount() != 0 {
		t.Fatal("stored deny kept the lease")
	}
	if ended := f.events(t, "read_file_lease_ended"); len(ended) != 1 ||
		ended[0].Fields["reason"] != "stored_deny" {
		t.Fatalf("ended events = %#v", ended)
	}
	rec, raised = f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseInvalid)
}

// A lease replaces only an approval asked for by the rule it was granted
// under; after a policy swap a new rule asks again.
func TestReadFileLease_PolicySwapEndsLease(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)

	// Reloading the same rule keeps the lease.
	f.setPolicy(t, "approve")
	rec, raised := f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	if info := leaseInfo(t, rec); raised != 0 || info["status"] != "used" {
		t.Fatalf("same rule raised %d, lease = %#v", raised, info)
	}

	f.setPolicyRule(t, "narrower-approve", "approve")
	rec, raised = f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeasePolicyChanged)
	if f.leaseCount() != 0 {
		t.Fatal("policy swap kept the lease")
	}

	// With fallback "approval" the read asks again and can get a new lease.
	f.setPolicy(t, "approve")
	token = f.grant(t, nil)
	f.setPolicyRule(t, "narrower-approve", "approve")
	rec, raised = f.read(t, leaseBody("watched.log", fmt.Sprintf(
		`{"token":%q,"fallback":"approval","ttl_ms":1000}`, token,
	)), nil)
	info := leaseInfo(t, rec)
	if raised != 1 || info["status"] != "granted" ||
		info["refused_code"] != toolErrorReadLeasePolicyChanged {
		t.Fatalf("fallback raised %d, lease = %#v", raised, info)
	}
	if f.leaseCount() != 1 {
		t.Fatalf("leases = %d, want only the new one", f.leaseCount())
	}
}

// A symlink swapped between the policy check and the open gets no lease, and
// a lease ends being usable once its symlink points elsewhere.
func TestReadFileLease_SymlinkSwap(t *testing.T) {
	f := newReadLeaseFixture(t)
	first := filepath.Join(f.workspace, "first.txt")
	second := filepath.Join(f.workspace, "second.txt")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte(filepath.Base(path)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pointAt := func(target string) {
		t.Helper()
		tmp := f.path + ".tmp"
		if err := os.Symlink(target, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, f.path); err != nil {
			t.Fatal(err)
		}
	}
	pointAt(first)
	f.beforeAnswer = func() { pointAt(second) }
	rec, raised := f.read(t, leaseBody("watched.log", `{"ttl_ms":1000}`), nil)
	if info := leaseInfo(t, rec); raised != 1 || info["status"] != "not_granted" ||
		info["reason"] != "target_changed" {
		t.Fatalf("swapped grant raised %d, lease = %#v", raised, info)
	}
	if f.leaseCount() != 0 {
		t.Fatal("swapped grant stored a lease")
	}

	f.beforeAnswer = nil
	pointAt(first)
	token := f.grant(t, nil)
	store := f.app.readLeaseStore()
	store.mu.Lock()
	for _, lease := range store.leases {
		if want, _ := filepath.EvalSymlinks(first); lease.target != want {
			t.Errorf("lease target = %q, want %q", lease.target, want)
		}
	}
	store.mu.Unlock()
	pointAt(second)
	rec, raised = f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	expectLeaseRefusal(t, rec, raised, toolErrorReadLeaseMismatch)
}

func limitTestLease(sessionID, lane string) *readLease {
	return &readLease{sessionID: sessionID, lane: readLeaseLane{id: lane}}
}

func grantLimitTestLease(
	t *testing.T,
	store *readLeaseStore,
	sessionID, lane string,
	ttl time.Duration,
) string {
	t.Helper()
	lease, _, limit, err := store.grant(limitTestLease(sessionID, lane), ttl)
	if err != nil {
		t.Fatal(err)
	}
	if lease == nil {
		return limit
	}
	return ""
}

func TestReadFileLease_Limits(t *testing.T) {
	store := newReadLeaseStore()
	lanes := readLeaseMaxPerSession / readLeaseMaxPerLane
	for lane := 0; lane < lanes; lane++ {
		name := fmt.Sprintf("lane-%d", lane)
		for i := 0; i < readLeaseMaxPerLane; i++ {
			if limit := grantLimitTestLease(t, store, "s0", name, time.Hour); limit != "" {
				t.Fatalf("lane %d lease %d refused by %s limit", lane, i, limit)
			}
		}
		// The last lane fills the session, whose limit applies first.
		want := "lane"
		if lane == lanes-1 {
			want = "session"
		}
		if limit := grantLimitTestLease(t, store, "s0", name, time.Hour); limit != want {
			t.Fatalf("lane %d over its limit: %q, want %q", lane, limit, want)
		}
	}
	if limit := grantLimitTestLease(t, store, "s0", "another", time.Hour); limit != "session" {
		t.Fatalf("session over its limit: %q", limit)
	}
	if len(store.leases) != readLeaseMaxPerSession ||
		len(store.bySession["s0"]) != readLeaseMaxPerSession {
		t.Fatalf("leases = %d", len(store.leases))
	}

	for session := 1; len(store.leases) < readLeaseMaxGlobal; session++ {
		id := fmt.Sprintf("s%d", session)
		for i := 0; i < readLeaseMaxPerLane && len(store.leases) < readLeaseMaxGlobal; i++ {
			if limit := grantLimitTestLease(t, store, id, "", time.Hour); limit != "" {
				t.Fatalf("session %s refused by %s limit", id, limit)
			}
		}
	}
	if limit := grantLimitTestLease(t, store, "fresh", "", time.Hour); limit != "global" {
		t.Fatalf("store over its limit: %q", limit)
	}
	store.endSession("s0", nil)
	if limit := grantLimitTestLease(t, store, "fresh", "", time.Hour); limit != "" ||
		len(store.bySession["s0"]) != 0 {
		t.Fatalf("grant after ending a session: %q", limit)
	}
}

// Expired leases count toward the limits until they are swept, so repeated
// short leases cannot grow the store.
func TestReadFileLease_ExpiredLeasesCountUntilSwept(t *testing.T) {
	store := newReadLeaseStore()
	var offset atomic.Int64
	store.now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	for i := 0; i < readLeaseMaxPerLane; i++ {
		if limit := grantLimitTestLease(t, store, "s", "", time.Second); limit != "" {
			t.Fatalf("lease %d refused by %s limit", i, limit)
		}
	}
	offset.Store(int64(time.Minute))
	if limit := grantLimitTestLease(t, store, "s", "", time.Second); limit != "lane" {
		t.Fatalf("expired leases not counted: %q", limit)
	}
	offset.Store(int64(readLeaseTombstone + 2*time.Minute))
	if limit := grantLimitTestLease(t, store, "s", "", time.Second); limit != "" {
		t.Fatalf("swept leases still counted: %q", limit)
	}
	if len(store.leases) != 1 || len(store.bySession["s"]) != 1 {
		t.Fatalf("leases = %d, session = %d", len(store.leases), len(store.bySession["s"]))
	}
}

// The limit is reported to the caller.
func TestReadFileLease_LimitReported(t *testing.T) {
	f := newReadLeaseFixture(t)
	store := f.app.readLeaseStore()
	for i := 0; i < readLeaseMaxPerLane; i++ {
		if limit := grantLimitTestLease(t, store, f.sess.ID, "", time.Hour); limit != "" {
			t.Fatalf("lease %d refused by %s limit", i, limit)
		}
	}
	rec, raised := f.read(t, leaseBody("watched.log", `{"ttl_ms":1000}`), nil)
	if info := leaseInfo(t, rec); raised != 1 || info["status"] != "not_granted" ||
		info["reason"] != "lease_limit" || info["limit"] != "lane" {
		t.Fatalf("limited grant raised %d, lease = %#v", raised, info)
	}
}

// Reads racing a rotation never return the new file under the lease.
func TestReadFileLease_ConcurrentIdentityChange(t *testing.T) {
	f := newReadLeaseFixture(t)
	token := f.grant(t, nil)
	body := leaseBody("watched.log", tokenLease(token, ""))
	const readers = 8
	results := make(chan *httptest.ResponseRecorder, readers*40)
	var wg sync.WaitGroup
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				results <- f.serve(f.sess.ID, "read_file", body, nil)
			}
		}()
	}
	time.Sleep(5 * time.Millisecond)
	if err := os.Rename(f.path, f.path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path, []byte("NEWNEWNEW"), 0o600); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(results)
	for rec := range results {
		response := decodeToolResponse(t, rec.Body.Bytes())
		switch {
		case rec.Code == http.StatusOK:
			if got := byteRangeContent(t, resultMap(t, response)); got != "0123456789" {
				t.Fatalf("leased read returned %q", got)
			}
		case rec.Code == http.StatusConflict &&
			response.Code == toolErrorFileIdentityChanged,
			rec.Code == http.StatusNotFound && response.Code == toolErrorFileNotFound,
			rec.Code == http.StatusForbidden && response.Code == toolErrorReadLeaseInvalid:
		default:
			t.Fatalf("unexpected response %d %s", rec.Code, rec.Body.String())
		}
	}
	rec := f.serve(f.sess.ID, "read_file", body, nil)
	if response := decodeToolResponse(t, rec.Body.Bytes()); rec.Code == http.StatusOK ||
		(response.Code != toolErrorReadLeaseInvalid &&
			response.Code != toolErrorFileIdentityChanged) {
		t.Fatalf("read after rotation = %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.serve(f.sess.ID, "read_file", body, nil); rec.Code != http.StatusForbidden ||
		f.leaseCount() != 0 {
		t.Fatalf("lease survived rotation: %d %s", rec.Code, rec.Body.String())
	}
}

// symlinkLeaseFixture makes watched.log a symlink to first.txt and has both
// need approval, under the rules watchedRule and targetRule.
func symlinkLeaseFixture(t *testing.T) (*readLeaseFixture, string) {
	t.Helper()
	f := newReadLeaseFixture(t)
	first := filepath.Join(f.workspace, "first.txt")
	if err := os.WriteFile(first, []byte("first.txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(first, f.path); err != nil {
		t.Fatal(err)
	}
	f.setTwoRules(t, "watched-approve", "target-approve")
	return f, first
}

// setTwoRules makes reads of watched.log and of first.txt need approval.
func (f *readLeaseFixture) setTwoRules(t *testing.T, watchedRule, targetRule string) {
	t.Helper()
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "read-lease-two-paths",
		FileRules: []policy.FileRule{
			{
				Name:       watchedRule,
				Paths:      []string{"/**/watched.log"},
				Operations: []string{"read"},
				Decision:   "approve",
			},
			{
				Name:       targetRule,
				Paths:      []string{"/**/first.txt"},
				Operations: []string{"read"},
				Decision:   "approve",
			},
			{Name: "allow-all", Paths: []string{"/**"}, Operations: []string{"*"},
				Decision: "allow"},
		},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.app.SwapPolicy(engine)
}

func (f *readLeaseFixture) leaseRules(t *testing.T) map[string]string {
	t.Helper()
	store := f.app.readLeaseStore()
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.leases) != 1 {
		t.Fatalf("leases = %d, want 1", len(store.leases))
	}
	for _, lease := range store.leases {
		return lease.rules
	}
	return nil
}

func TestReadFileLease_CoversEveryPathOrNone(t *testing.T) {
	f, first := symlinkLeaseFixture(t)
	rec, raised := f.read(t, leaseBody("watched.log", `{"ttl_ms":60000}`), nil)
	info := leaseInfo(t, rec)
	token, _ := info["token"].(string)
	if raised != 2 || info["status"] != "granted" || token == "" {
		t.Fatalf("grant raised %d approvals, lease = %#v", raised, info)
	}
	rules := f.leaseRules(t)
	if rules[f.path] != "watched-approve" || rules[first] != "target-approve" {
		t.Fatalf("lease rules = %#v", rules)
	}

	// The lease replaces both approvals.
	rec, raised = f.read(t, leaseBody("watched.log", tokenLease(token, "")), nil)
	if info := leaseInfo(t, rec); raised != 0 || info["status"] != "used" {
		t.Fatalf("reuse raised %d approvals, lease = %#v", raised, info)
	}

	// When one path's rule changes, the lease covers none of them: it ends,
	// both paths are approved again, and the new lease covers both.
	f.setTwoRules(t, "watched-approve", "target-approve-v2")
	body := fmt.Sprintf(`{"path":"watched.log","byte_offset":0,"lease":`+
		`{"token":%q,"fallback":"approval","ttl_ms":60000}}`, token)
	rec, raised = f.read(t, body, nil)
	info = leaseInfo(t, rec)
	if raised != 2 || info["status"] != "granted" ||
		info["refused_code"] != toolErrorReadLeasePolicyChanged {
		t.Fatalf("re-approval raised %d approvals, lease = %#v", raised, info)
	}
	rules = f.leaseRules(t)
	if rules[f.path] != "watched-approve" || rules[first] != "target-approve-v2" {
		t.Fatalf("new lease rules = %#v", rules)
	}
}

func TestReadFileLease_GrantNeedsThePathToStillResolveToTheTarget(t *testing.T) {
	f, first := symlinkLeaseFixture(t)
	second := filepath.Join(f.workspace, "second.txt")
	if err := os.WriteFile(second, []byte("second.txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The link moves after the read, before the grant.
	readLeaseBeforeGrantHook = func() {
		tmp := f.path + ".tmp"
		if err := os.Symlink(second, tmp); err != nil {
			t.Error(err)
		}
		if err := os.Rename(tmp, f.path); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { readLeaseBeforeGrantHook = func() {} })

	rec, raised := f.read(t, leaseBody("watched.log", `{"ttl_ms":60000}`), nil)
	info := leaseInfo(t, rec)
	if raised != 2 || info["status"] != "not_granted" || info["reason"] != "target_changed" {
		t.Fatalf("grant raised %d approvals, lease = %#v", raised, info)
	}
	result := resultMap(t, decodeToolResponse(t, rec.Body.Bytes()))
	if got := byteRangeContent(t, result); got != "first.txt" {
		t.Fatalf("read %q, want the checked target %s", got, first)
	}
	if f.leaseCount() != 0 {
		t.Fatal("a lease was stored for a path that moved")
	}
}

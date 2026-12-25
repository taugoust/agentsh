//go:build linux

package guestcontrol

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/peerns"
	"golang.org/x/sys/unix"
)

const (
	hostFixtureToken  = "1111111111111111111111111111111111111111111111111111111111111111"
	guestFixtureToken = "2222222222222222222222222222222222222222222222222222222222222222"
)

// This is an actual exec'd host process, not a launcher mock. It exercises the
// Unix peer credentials of the exact process that receives the remote cap.
func TestHostSubagentHelperProcess(t *testing.T) {
	if os.Getenv("AGENTSH_SUBAGENT_ID") == "" {
		return
	}
	for _, value := range append(os.Environ(), os.Args...) {
		if strings.Contains(value, hostFixtureToken) || strings.Contains(value, guestFixtureToken) {
			os.Exit(90)
		}
	}
	task := os.Args[len(os.Args)-1]
	if strings.HasPrefix(task, "helper-") {
		leaf := "descendant-leaf"
		if task == "helper-omit" {
			leaf = "omit"
		}
		if task == "helper-parent" {
			leaf = "parent"
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestHostSubagentHelperProcess$", "--", leaf)
		cmd.Env, cmd.Stdout, cmd.Stderr = os.Environ(), os.Stdout, os.Stderr
		if task == "helper-setsid" {
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		}
		if err := cmd.Run(); err != nil {
			os.Exit(96)
		}
		os.Exit(0)
	}
	for _, key := range []string{
		"AGENTSH_API_KEY", "AGENTSH_TOKEN", "AGENTSH_NETHELPER_SOCKET",
		"AGENTSH_HOST_EGRESS_APPROVAL_TOKEN", "AGENTSH_DETACHED_CONTROL_TOKEN",
	} {
		if os.Getenv(key) != "" {
			os.Exit(91)
		}
	}
	if os.Getenv("PI_AUTO") != "1" || os.Getenv("AGENTSH_SUBAGENT_DEPTH") != "1" ||
		os.Getenv("PI_AGENTSH_REMOTE_CWD") != os.Getenv("AGENTSH_SUBAGENT_CWD") ||
		os.Getenv("PI_AGENTSH_READ_MODE") != "supervised" ||
		os.Getenv("PI_AGENTSH_WORKSPACE_MODE") != "shadow" {
		os.Exit(92)
	}
	step := os.Getenv("AGENTSH_SUBAGENT_STEP")
	if (os.Getenv("AGENTSH_SUBAGENT_MODE") == "chain" && step == "0") ||
		(os.Getenv("AGENTSH_SUBAGENT_MODE") != "chain" && step != "0") {
		os.Exit(92)
	}
	cwd, cwdErr := os.Getwd()
	if cwdErr != nil || strings.HasPrefix(cwd, "/workspace") {
		os.Exit(95)
	}
	if task == "survive" {
		read, write, err := os.Pipe()
		if err != nil {
			os.Exit(97)
		}
		defer read.Close()
		null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			os.Exit(97)
		}
		cmd := exec.Command(
			os.Args[0],
			"-test.run=^TestHostSubagentHelperProcess$",
			"--",
			"survivor",
		)
		cmd.Env, cmd.Stdout, cmd.Stderr = os.Environ(), null, null
		cmd.ExtraFiles = []*os.File{write}
		if err := cmd.Start(); err != nil {
			os.Exit(97)
		}
		_ = write.Close()
		if _, err := io.ReadFull(read, make([]byte, 1)); err != nil {
			os.Exit(97)
		}
		_ = cmd.Process.Release()
		emitHostFixtureFinal(task)
		os.Exit(0)
	}
	socket := strings.TrimPrefix(os.Getenv("AGENTSH_SESSION_SUPERVISOR"), "unix://")
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}, DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	path := "/api/v1/sessions/" + os.Getenv("AGENTSH_SESSION_ID") + "/tools/exec_bash"
	if task == "mismatch" {
		path = "/api/v1/sessions/another-session/tools/exec_bash"
	}
	req, _ := http.NewRequest(http.MethodPost, "http://relay"+path, strings.NewReader(task))
	if task != "omit" && task != "parent" {
		req.Header.Set(hostChildCapabilityHeader, os.Getenv("AGENTSH_CHILD_CAPABILITY"))
	}
	if task == "hop" {
		req.Header.Set("Connection", hostChildCapabilityHeader)
	}
	if task == "parent" {
		req.Header.Set(detachedtransport.ControlTokenHeader, hostFixtureToken)
	}
	response, err := client.Do(req)
	if err != nil {
		os.Exit(93)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	transport.CloseIdleConnections()
	want := http.StatusOK
	if task == "omit" || task == "mismatch" || task == "parent" {
		want = http.StatusForbidden
	}
	if response.StatusCode != want {
		os.Exit(94)
	}
	if task == "survivor" {
		listener, err := net.Listen("unix", filepath.Join(os.Getenv("PI_CODING_AGENT_DIR"), "h"))
		if err != nil {
			os.Exit(98)
		}
		ready := os.NewFile(3, "fixture-ready")
		if _, err := ready.Write([]byte("r")); err != nil {
			os.Exit(98)
		}
		_ = ready.Close()
		for {
			conn, err := listener.Accept()
			if err != nil {
				os.Exit(98)
			}
			var command [1]byte
			if _, err := io.ReadFull(conn, command[:]); err != nil {
				os.Exit(98)
			}
			if command[0] == 'q' {
				_ = conn.Close()
				os.Exit(0)
			}
			probe, _ := http.NewRequest(http.MethodGet, "http://relay/health", nil)
			probe.Header.Set(detachedtransport.ControlTokenHeader, hostFixtureToken)
			if command[0] == 'c' {
				probe.Header.Del(detachedtransport.ControlTokenHeader)
				probe.Header.Set(hostChildCapabilityHeader, os.Getenv("AGENTSH_CHILD_CAPABILITY"))
			}
			response, err := client.Do(probe)
			if err != nil {
				os.Exit(98)
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			_, _ = fmt.Fprint(conn, response.StatusCode)
			_ = conn.Close()
		}
	}
	if task == "block" {
		time.Sleep(time.Hour)
	}
	if task == "fail" {
		os.Exit(3)
	}
	if task == "large" {
		task = strings.Repeat("x", 96*1024)
	}
	if task == "step" {
		task = step
	}
	emitHostFixtureFinal(task)
	os.Exit(0)
}

func emitHostFixtureFinal(task string) {
	text, _ := json.Marshal(task)
	fmt.Printf(`{"type":"message_end","message":{"role":"assistant",`+
		`"content":[{"type":"text","text":%s}],"stopReason":"stop"}}`+"\n", text)
	fmt.Println(`{"type":"agent_settled"}`)
}

type hostFixtureControl struct {
	mu            sync.Mutex
	next          byte
	prepared      map[string]RemoteSubagentPrepareRequest
	activated     map[string]bool
	revoked       map[string]bool
	stored        map[string]RemoteSubagentResultRequest
	storeError    bool
	timeoutMS     int64
	activateError bool
	revokeError   bool
	started       chan struct{}
}

func (c *hostFixtureControl) PrepareRemoteSubagent(
	_ context.Context, request RemoteSubagentPrepareRequest,
) (RemoteSubagentPrepared, error) {
	if err := request.Validate(); err != nil {
		return RemoteSubagentPrepared{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	capability := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string(c.next), 32)))
	c.prepared[capability] = request
	return RemoteSubagentPrepared{
		Capability: capability, Cwd: request.Cwd, TimeoutMS: c.timeoutMS,
	}, nil
}

func (c *hostFixtureControl) ActivateRemoteSubagent(_ context.Context, cap string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activateError {
		return errors.New("activation failed")
	}
	c.activated[cap] = true
	return nil
}

func (c *hostFixtureControl) RevokeRemoteSubagent(_ context.Context, cap string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked[cap] = true
	if c.revokeError {
		return errors.New("revocation failed")
	}
	return nil
}

func (c *hostFixtureControl) StoreRemoteSubagentResult(
	_ context.Context, request RemoteSubagentResultRequest,
) (RemoteSubagentStoredResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.activated[request.Capability] || c.revoked[request.Capability] {
		return RemoteSubagentStoredResult{}, errors.New("artifact capability inactive or revoked")
	}
	c.stored[request.Capability] = request
	if c.storeError {
		return RemoteSubagentStoredResult{}, errors.New("storage failed secret=must-not-leak")
	}
	if int64(len(request.Final)) <= request.ThresholdBytes {
		return RemoteSubagentStoredResult{}, nil
	}
	complete := true
	return RemoteSubagentStoredResult{
		FullResultPath: "/workspace/.agentsh-output/result.md", FinalTruncated: true,
		FinalTotalBytes: int64(len(request.Final)), FinalInlineBytes: request.ThresholdBytes,
		ArtifactBytes: int64(len(request.Final)), ArtifactComplete: &complete,
	}, nil
}

type hostFixtureGuestRequest struct {
	path   string
	header http.Header
	body   []byte
}

type hostSubagentFixture struct {
	relay            *HostRelay
	client           *http.Client
	control          *hostFixtureControl
	guestCalls       atomic.Int64
	guestConnections atomic.Int64
	guestRequests    chan hostFixtureGuestRequest
	stop             context.CancelFunc
	done             chan error
	once             sync.Once
}

func newHostSubagentFixture(t *testing.T, plannedStateDir ...string) *hostSubagentFixture {
	t.Helper()
	// Verify the actual test kernel supports mandatory peer pinning.
	checkPath := filepath.Join(t.TempDir(), "p")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: checkPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", checkPath)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := peerns.Pin(accepted)
	if err != nil {
		t.Fatal(err)
	}
	pinErr := peer.Alive()
	peer.Close()
	_ = accepted.Close()
	_ = conn.Close()
	_ = listener.Close()
	if errors.Is(pinErr, peerns.ErrUnpinned) {
		t.Skip("kernel has no SO_PEERPIDFD")
	}
	if pinErr != nil {
		t.Fatal(pinErr)
	}

	fixture := &hostSubagentFixture{
		done: make(chan error, 1), guestRequests: make(chan hostFixtureGuestRequest, 100),
	}
	manifest := testManifest(t.TempDir())
	guestPath := filepath.Join(t.TempDir(), "g")
	guestListener, err := net.Listen("unix", guestPath)
	if err != nil {
		t.Fatal(err)
	}
	fixture.control = &hostFixtureControl{
		prepared:  make(map[string]RemoteSubagentPrepareRequest),
		activated: make(map[string]bool), revoked: make(map[string]bool),
		stored:    make(map[string]RemoteSubagentResultRequest),
		timeoutMS: 60_000, started: make(chan struct{}, 20),
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.guestCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(fmt.Sprint(r.Header), hostFixtureToken) ||
			strings.Contains(string(body), hostFixtureToken) {
			t.Error("host frontend token crossed guest supervisor boundary")
		}
		fixture.guestRequests <- hostFixtureGuestRequest{r.URL.Path, r.Header.Clone(), body}
		if strings.Contains(r.URL.Path, "/tools/exec_bash") {
			if r.Header.Get(hostChildCapabilityHeader) == "" {
				t.Error("guest child cap missing")
			}
			if r.Header.Get(detachedtransport.ControlTokenHeader) != "" {
				t.Error("guest child received detached parent authority")
			}
			fixture.control.started <- struct{}{}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":"same guest session"}`))
	})}
	go func() { _ = server.Serve(guestListener) }()
	t.Cleanup(func() { _ = server.Close() })
	client, err := newClient(manifest, func(
		_ context.Context, cid, port uint32,
	) (controlConn, error) {
		fixture.guestConnections.Add(1)
		if cid != manifest.VSockCID || port != manifest.SupervisorPort {
			return nil, errors.New("unexpected guest connection")
		}
		server, client := net.Pipe()
		go func() {
			_ = relaySupervisorConnection(context.Background(), server, manifest, guestPath)
		}()
		return client, nil
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	fixture.relay, err = ListenHostRelay(filepath.Join(parent, "r"), client)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runtime := &HostSubagentRuntime{
		Command: executable, Args: []string{"-test.run=^TestHostSubagentHelperProcess$", "--"},
		TaskMode: "arg", Protocol: "pi-json", AgentDir: t.TempDir(), MaxDepth: 1,
	}
	if len(plannedStateDir) == 1 {
		runtime.AgentDir = filepath.Join(plannedStateDir[0], "pi-home", "pi-agent")
	}
	if err := fixture.relay.ConfigureSubagents(
		"fixture-session", hostFixtureToken, guestFixtureToken, runtime, plannedStateDir...,
	); err != nil {
		t.Fatal(err)
	}
	fixture.relay.subagents.control = fixture.control
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", fixture.relay.Path())
		}, DisableKeepAlives: true,
	}
	fixture.client = &http.Client{Transport: transport, Timeout: 10 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	fixture.stop = cancel
	go func() { fixture.done <- fixture.relay.Serve(ctx) }()
	t.Cleanup(func() {
		fixture.close(t)
		transport.CloseIdleConnections()
	})
	return fixture
}

func (f *hostSubagentFixture) close(t *testing.T) {
	t.Helper()
	f.once.Do(func() {
		f.stop()
		select {
		case err := <-f.done:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("host relay failed to join")
		}
	})
}

type hostFixtureResponse struct {
	StatusCode int
	Header     http.Header
}

func (f *hostSubagentFixture) request(
	t *testing.T, path, body, control, child string,
) (hostFixtureResponse, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://relay"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if control != "" {
		req.Header.Set(detachedtransport.ControlTokenHeader, control)
	}
	if child != "" {
		req.Header.Set(hostChildCapabilityHeader, child)
	}
	response, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return hostFixtureResponse{StatusCode: response.StatusCode, Header: response.Header}, data
}

const hostFixtureSpawn = "/api/v1/sessions/fixture-session/tools/spawn_subagent"

func TestHostSubagentFrontendAuthenticationAndOrdinaryForwarding(t *testing.T) {
	f := newHostSubagentFixture(t)
	for _, token := range []string{"", strings.Repeat("2", 64)} {
		response, _ := f.request(t, hostFixtureSpawn, `{"task":"single"}`, token, "")
		if response.StatusCode != http.StatusForbidden {
			t.Fatal(response.StatusCode)
		}
	}
	if f.guestCalls.Load() != 0 {
		t.Fatal("unauthenticated spawn reached guest")
	}
	for _, path := range []string{"/health", "/api/v1/sessions/fixture-session"} {
		response, _ := f.request(t, path, "", "", "")
		if response.StatusCode != http.StatusForbidden {
			t.Fatal("capless request accepted")
		}
		response, _ = f.request(t, path, "", hostFixtureToken, "")
		if response.StatusCode != http.StatusOK {
			t.Fatal(response.StatusCode)
		}
	}
	if f.guestCalls.Load() != 2 {
		t.Fatal("authenticated ordinary APIs no longer forward")
	}
}

func TestHostRelayFrontendCannotReachRemoteSubagentControlRoutes(t *testing.T) {
	f := newHostSubagentFixture(t)
	for _, operation := range []string{"prepare", "activate", "revoke", "result"} {
		for _, route := range []string{
			"/tools/remote_subagent/", "/tools/%72emote_subagent/",
			"/tools%2fremote_subagent/", "/tools/remote%5fsubagent/",
			"/tools/remote_subagent%2f", "/tools%252fremote%255fsubagent%252f",
		} {
			path := "/api/v1/sessions/fixture-session" + route + operation
			response, _ := f.request(t, path, "{}", hostFixtureToken, "")
			if response.StatusCode != http.StatusForbidden {
				t.Fatalf("frontend control route %s returned %d", path, response.StatusCode)
			}
		}
	}
	if f.guestConnections.Load() != 0 || f.guestCalls.Load() != 0 {
		t.Fatal("frontend control route reached guest connection")
	}
}

func TestHostSubagentSingleParallelChainAndRevocation(t *testing.T) {
	f := newHostSubagentFixture(t)
	cases := []struct {
		body  string
		final string
		count int
	}{
		{`{"request_id":"single","task":"one","cwd":"/workspace/repo-a"}`, "one", 1},
		{`{"request_id":"hop","task":"hop"}`, "hop", 1},
		{`{"request_id":"metadata","task":"meta","acceptance":["passes"],` +
			`"verification":{"command":"false"},"agent":"worker","profile":"coding",` +
			`"command":"/untrusted/model-command"}`, "meta", 1},
		{`{"request_id":"parallel","tasks":[{"task":"two","cwd":"/workspace/repo-a",` +
			`"acceptance":["works"],"profile":"coding"},` +
			`{"task":"three","cwd":"/workspace/repo-b","agent":"worker"}]}`,
			"[task 1] two\n\n[task 2] three", 2},
		{`{"request_id":"chain","chain":[{"task":"start"},{"task":"{previous}-end"}]}`,
			"start-end", 2},
	}
	for _, tc := range cases {
		response, data := f.request(t, hostFixtureSpawn, tc.body, hostFixtureToken, "")
		var decoded struct {
			OK     bool                 `json:"ok"`
			Result hostSubagentResponse `json:"result"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || !decoded.OK ||
			decoded.Result.Final != tc.final || len(decoded.Result.Results) != tc.count {
			t.Fatalf("spawn response = %s (%d)", data, response.StatusCode)
		}
		for _, child := range decoded.Result.Results {
			if child.Terminal.State != "completed" || !child.ProtocolSettled {
				t.Fatalf("child result = %+v", child)
			}
		}
	}
	f.control.mu.Lock()
	defer f.control.mu.Unlock()
	if len(f.control.prepared) != 7 || len(f.control.revoked) != 7 ||
		len(f.control.activated) != 7 {
		t.Fatal("missing guest capability cleanup")
	}
	for cap := range f.control.prepared {
		response, _ := f.request(t,
			"/api/v1/sessions/fixture-session/tools/exec_bash", "", "", cap)
		if response.StatusCode != http.StatusForbidden {
			t.Fatal("replayed cap accepted")
		}
	}
}

func TestHostSubagentStepMetadataMatchesNativeOrchestration(t *testing.T) {
	f := newHostSubagentFixture(t)
	for _, tc := range []struct {
		body  string
		steps []string
	}{
		{`{"task":"step"}`, []string{"0"}},
		{`{"tasks":[{"task":"step"},{"task":"step"}]}`, []string{"0", "0"}},
		{`{"chain":[{"task":"step"},{"task":"step"}]}`, []string{"1", "2"}},
	} {
		_, data := f.request(t, hostFixtureSpawn, tc.body, hostFixtureToken, "")
		var decoded struct {
			Result hostSubagentResponse `json:"result"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if len(decoded.Result.Results) != len(tc.steps) {
			t.Fatalf("missing steps: %s", data)
		}
		for i, result := range decoded.Result.Results {
			if result.Terminal.State != "completed" || result.Final != tc.steps[i] {
				t.Fatalf("incorrect step metadata: %s", data)
			}
		}
	}
}

func TestHostSubagentChildOmissionMismatchAndParentTokenDenied(t *testing.T) {
	f := newHostSubagentFixture(t)
	for _, task := range []string{"omit", "mismatch", "parent", "helper-omit", "helper-parent"} {
		body, _ := json.Marshal(map[string]string{"task": task})
		_, data := f.request(t, hostFixtureSpawn, string(body), hostFixtureToken, "")
		var decoded struct {
			Result hostSubagentResponse `json:"result"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Result.Terminal.State != "completed" {
			t.Fatalf("%s: %s", task, data)
		}
	}
	if f.guestCalls.Load() != 0 {
		t.Fatal("invalid child reached guest")
	}
}

func TestHostSubagentDescendantCapabilityAndAncestry(t *testing.T) {
	f := newHostSubagentFixture(t)
	for _, task := range []string{"helper-group", "helper-setsid"} {
		body, _ := json.Marshal(map[string]string{"task": task})
		_, data := f.request(t, hostFixtureSpawn, string(body), hostFixtureToken, "")
		var decoded struct {
			Result hostSubagentResponse `json:"result"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Result.Terminal.State != "completed" ||
			decoded.Result.Final != "descendant-leaf" {
			t.Fatalf("%s: %s", task, data)
		}
	}
	if f.guestCalls.Load() != 2 {
		t.Fatal("legitimate descendant capabilities were not forwarded")
	}
}

func TestHostSubagentSurvivingHelperCannotClaimFrontendAfterLeaderExit(t *testing.T) {
	f := newHostSubagentFixture(t)
	_, data := f.request(t, hostFixtureSpawn, `{"task":"survive"}`, hostFixtureToken, "")
	var decoded struct {
		Result hostSubagentResponse `json:"result"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Result.Terminal.State != "completed" {
		t.Fatalf("leader failed: %s", data)
	}
	path := filepath.Join(f.relay.subagents.runtime.AgentDir, "h")
	f.relay.subagents.mu.Lock()
	fd := -1
	for _, child := range f.relay.subagents.children {
		for _, member := range child.members {
			if candidate, err := unix.PidfdOpen(member.pid, 0); err == nil {
				fd = candidate
				break
			}
		}
	}
	f.relay.subagents.mu.Unlock()
	if fd < 0 {
		t.Fatal("surviving helper was not pinned in tombstone")
	}
	t.Cleanup(func() {
		_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
		_ = unix.Close(fd)
	})
	for _, command := range []byte{'p', 'c'} {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte{command})
		status, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil || string(status) != "403" {
			t.Fatalf("surviving helper retained authority: %s, %v", status, err)
		}
	}
	response, _ := f.request(t, "/health", "", hostFixtureToken, "")
	if response.StatusCode != http.StatusOK {
		t.Fatal("unrelated authenticated frontend denied")
	}
	if f.guestCalls.Load() != 2 {
		t.Fatal("surviving helper reached guest")
	}
	f.close(t)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, err := unix.Poll(poll, 5000); err != nil || n != 1 {
		t.Fatalf("relay teardown did not stop pinned helper: %d, %v", n, err)
	}
}

func TestHostSubagentLargeResultArtifactStoredBeforeRevocation(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			f := newHostSubagentFixture(t)
			f.control.storeError = fail
			_, data := f.request(t, hostFixtureSpawn,
				`{"task":"large","result_artifact_threshold_bytes":2048}`, hostFixtureToken, "")
			var decoded struct {
				Result hostSubagentResponse `json:"result"`
			}
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if len(decoded.Result.Results) != 1 {
				t.Fatalf("missing result: %s", data)
			}
			result := decoded.Result.Results[0]
			if result.Terminal.State != "completed" || len(result.Final) != 96*1024 ||
				result.ArtifactComplete == nil || *result.ArtifactComplete == fail {
				t.Fatal("artifact failure lost completed model result or completeness metadata")
			}
			if fail {
				if result.ArtifactError == "" ||
					strings.Contains(result.ArtifactError, "must-not-leak") {
					t.Fatal("artifact failure diagnostic missing or unsafe")
				}
			} else if result.FullResultPath != "/workspace/.agentsh-output/result.md" ||
				!result.FinalTruncated || result.FinalTotalBytes != 96*1024 ||
				result.FinalInlineBytes != 2048 || result.ArtifactBytes != 96*1024 {
				t.Fatal("guest result artifact metadata not preserved")
			}
			f.control.mu.Lock()
			defer f.control.mu.Unlock()
			if len(f.control.stored) != 1 || len(f.control.revoked) != 1 {
				t.Fatal("large result not stored before cap revocation")
			}
			for cap, request := range f.control.stored {
				if len(request.Final) != 96*1024 || request.ThresholdBytes != 2048 ||
					request.Protocol != "pi-json" || !request.ProtocolSettled ||
					!f.control.revoked[cap] {
					t.Fatal("incorrect remote artifact lifecycle")
				}
			}
		})
	}
}

func TestHostSubagentStreamingReplayAndValidation(t *testing.T) {
	f := newHostSubagentFixture(t)
	body := `{"request_id":"streamed","task":"stream","stream":true}`
	response, data := f.request(t, hostFixtureSpawn, body, hostFixtureToken, "")
	if response.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatal(response.Header)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var events []string
	for _, line := range lines {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event["event"].(string))
	}
	if len(events) < 5 || events[0] != "subagent_start" ||
		events[len(events)-1] != "done" {
		t.Fatal(events)
	}
	response, _ = f.request(t, hostFixtureSpawn, body, hostFixtureToken, "")
	if response.StatusCode != http.StatusConflict {
		t.Fatal("request replay accepted")
	}
	for _, body := range []string{
		`{"mode":"draft","task":"no"}`, `{"task":"bad","cwd":"/etc"}`,
		`{"task":"one","tasks":[{"task":"two"}]}`, `{"task":"no"} {}`,
	} {
		before := f.guestCalls.Load()
		_, data := f.request(t, hostFixtureSpawn, body, hostFixtureToken, "")
		if strings.Contains(string(data), `"state":"completed"`) {
			t.Fatalf("invalid request succeeded: %s", data)
		}
		if f.guestCalls.Load() != before {
			t.Fatal("invalid request reached guest tools")
		}
	}
}

func TestHostSubagentGuestPolicyTimeoutAndFailureCleanup(t *testing.T) {
	for _, kind := range []string{"timeout", "activation", "process", "start"} {
		t.Run(kind, func(t *testing.T) {
			f := newHostSubagentFixture(t)
			task := "fail"
			switch kind {
			case "timeout":
				f.control.timeoutMS = 100
				task = "block"
			case "activation":
				f.control.activateError = true
			case "start":
				invalid := filepath.Join(t.TempDir(), "invalid-executable")
				if err := os.WriteFile(invalid, []byte("not an executable\n"), 0o700); err != nil {
					t.Fatal(err)
				}
				f.relay.subagents.runtime.Command = invalid
			}
			body, _ := json.Marshal(map[string]any{"task": task, "timeout_ms": 60000})
			_, data := f.request(t, hostFixtureSpawn, string(body), hostFixtureToken, "")
			var decoded struct {
				Result hostSubagentResponse `json:"result"`
			}
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Result.Terminal.State == "completed" {
				t.Fatalf("failure completed: %s", data)
			}
			if kind == "timeout" && decoded.Result.Terminal.State != "timed_out" {
				t.Fatalf("policy timeout not preserved: %s", data)
			}
			f.control.mu.Lock()
			defer f.control.mu.Unlock()
			if len(f.control.prepared) != 1 || len(f.control.revoked) != 1 {
				t.Fatal("failure did not revoke prepared capability")
			}
		})
	}
}

func TestHostSubagentCancelAndSessionTeardown(t *testing.T) {
	for _, teardown := range []bool{false, true} {
		t.Run(fmt.Sprint(teardown), func(t *testing.T) {
			f := newHostSubagentFixture(t)
			done := make(chan error, 1)
			go func() {
				req, _ := http.NewRequest(http.MethodPost, "http://relay"+hostFixtureSpawn,
					strings.NewReader(`{"request_id":"cancel-me","task":"block"}`))
				req.Header.Set(detachedtransport.ControlTokenHeader, hostFixtureToken)
				resp, err := f.client.Do(req)
				if err == nil {
					_, err = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				done <- err
			}()
			select {
			case <-f.control.started:
			case <-time.After(5 * time.Second):
				t.Fatal("child did not reach guest")
			}
			if teardown {
				f.close(t)
			} else {
				response, _ := f.request(t, hostFixtureSpawn+"/cancel-me/cancel", "{}",
					hostFixtureToken, "")
				if response.StatusCode != http.StatusOK {
					t.Fatal(response.StatusCode)
				}
			}
			select {
			case err := <-done:
				if !teardown && err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("cancelled request did not join")
			}
			f.control.mu.Lock()
			defer f.control.mu.Unlock()
			if len(f.control.revoked) != 1 {
				t.Fatal("cancelled child cap not revoked")
			}
		})
	}
}

func TestHostSubagentRejectsMissingUnpinnedAndStalePeer(t *testing.T) {
	f := newHostSubagentFixture(t)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{
		Name: filepath.Join(t.TempDir(), "p"), Net: "unix",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	accepted, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	stale, err := peerns.Pin(accepted)
	if err != nil {
		t.Fatal(err)
	}
	stale.Close()
	for _, peer := range []*peerns.Peer{nil, stale} {
		req := httptest.NewRequest(http.MethodPost, hostFixtureSpawn,
			strings.NewReader(`{"task":"no"}`))
		req.Header.Set(detachedtransport.ControlTokenHeader, hostFixtureToken)
		if peer != nil {
			req = req.WithContext(context.WithValue(req.Context(), hostRelayPeerKey{}, peer))
		}
		w := httptest.NewRecorder()
		f.relay.serveHostHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatal("unpinned or stale peer accepted")
		}
	}
	if f.guestCalls.Load() != 0 {
		t.Fatal("unpinned peer reached guest")
	}
}

func TestHostSubagentLiveCapabilityCannotBeReplayedByAnotherProcess(t *testing.T) {
	f := newHostSubagentFixture(t)
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "http://relay"+hostFixtureSpawn,
			strings.NewReader(`{"request_id":"live","task":"block"}`))
		req.Header.Set(detachedtransport.ControlTokenHeader, hostFixtureToken)
		resp, err := f.client.Do(req)
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		done <- err
	}()
	select {
	case <-f.control.started:
	case <-time.After(5 * time.Second):
		t.Fatal("child did not start")
	}
	f.control.mu.Lock()
	capability := ""
	for cap := range f.control.prepared {
		capability = cap
	}
	f.control.mu.Unlock()
	for _, cap := range []string{capability, "invalid", " " + capability} {
		response, _ := f.request(t, "/api/v1/sessions/fixture-session/tools/exec_bash",
			"", "", cap)
		if response.StatusCode != http.StatusForbidden {
			t.Fatal("live stolen cap accepted")
		}
	}
	if f.guestCalls.Load() != 1 {
		t.Fatal("replay reached guest")
	}
	_, _ = f.request(t, hostFixtureSpawn+"/live/cancel", "{}", hostFixtureToken, "")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child cancellation did not finish")
	}
}

func TestHostSubagentRuntimeArgsAndAuthoritySanitization(t *testing.T) {
	args, err := splitHostSubagentArgs(`--one '' "" 'two words' three\ four`)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(args, []string{"--one", "", "", "two words", "three four"}) {
		t.Fatal(args)
	}
	if _, err := splitHostSubagentArgs(`'unterminated`); err == nil {
		t.Fatal("invalid quote accepted")
	}
	env := hostSubagentEnvironment([]string{
		"AGENTSH_DETACHED_CONTROL_TOKEN=secret", "AGENTSH_CHILD_CAPABILITY=old",
		"AGENTSH_NETHELPER_SOCKET=authority", "PI_AUTO=old", "PI_CODING_AGENT_DIR=old",
		"NODE_OPTIONS=--require=untrusted", "ANTHROPIC_API_KEY=host-only", "PATH=/bin",
	})
	if !reflect.DeepEqual(env, []string{"ANTHROPIC_API_KEY=host-only", "PATH=/bin"}) {
		t.Fatal(env)
	}
}

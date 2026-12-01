package api

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/netmonitor"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
)

const jailedCommandProbesEnv = "AGENTSH_TEST_JAILED_COMMAND_PROBES"

// TestDetachedControlJailedCommandCannotReachSupervisorThroughProxy runs a
// separate command process that has only the session proxy, as a strict
// command jail leaves it (the jail permits the exact proxy endpoint and
// nothing else on loopback). The unit environment cannot run the strict jail
// itself, so the proxy is started the way session setup starts it and the
// command is a child process given the proxy URL. Through that proxy the
// command must not reach any supervisor listener: an API served over TCP,
// the session proxy itself, or a command-local proxy. A dev server the
// command runs itself on another loopback port stays reachable.
func TestDetachedControlJailedCommandCannotReachSupervisorThroughProxy(t *testing.T) {
	if probes := os.Getenv(jailedCommandProbesEnv); probes != "" {
		runJailedCommandProbes(probes)
		return
	}

	st := newSQLiteStore(t)
	manager := session.NewManager(4)
	sess, err := manager.Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(st, st))
	app.cfg.Development.DetachedControlOnly = true
	app.cfg.Sandbox.Network.Enabled = true
	app.cfg.Sandbox.Network.ProxyListenAddr = "127.0.0.1:0"
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "allow-localhost",
		NetworkRules: []policy.NetworkRule{{
			// Mirrors the shipped allow-localhost rules.
			Name:     "allow-localhost",
			CIDRs:    []string{"127.0.0.0/8"},
			Decision: "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	app.SwapPolicy(engine)
	sess.SetPolicyEngine(engine)
	// The proxy reaches only loopback listeners created in one of the
	// session's command cgroups. The unit environment cannot create one, so
	// the test's own cgroup, which the probe command inherits, stands in.
	cgroupProbe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	commandCgroup, err := netmonitor.TCPListenerCgroupID(cgroupProbe.Addr())
	_ = cgroupProbe.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sess.RegisterCommandCgroup(commandCgroup))

	// Stand-in for the supervisor API on TCP: the real router, unmarked, in
	// the supervisor process. The proxy must refuse it before the router's
	// own unix-only guard is ever reached.
	api := httptest.NewServer(app.Router())
	t.Cleanup(api.Close)
	apiAddr := strings.TrimPrefix(api.URL, "http://")

	if err := app.startExplicitProxy(context.Background(), sess); err != nil {
		t.Fatal(err)
	}
	// A strict jail makes the proxy the command's only path to the network,
	// which turns on the session listener guard.
	sess.SetProxyNetworkBoundary(true)
	t.Cleanup(func() { _ = sess.CloseProxy() })
	sessionProxy, err := url.Parse(sess.ProxyURL())
	if err != nil || sessionProxy.Host == "" {
		t.Fatalf("session proxy URL %q: %v", sess.ProxyURL(), err)
	}
	commandProxy, err := app.startCommandExplicitProxy(context.Background(), sess, "cmd-other")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = commandProxy.Close() })
	otherProxy, err := url.Parse(commandProxy.URL())
	if err != nil || otherProxy.Host == "" {
		t.Fatalf("command proxy URL %q: %v", commandProxy.URL(), err)
	}

	execPath := "/api/v1/sessions/" + sess.ID + "/tools/exec_bash"
	probes := []string{
		"connect " + apiAddr,
		"http " + apiAddr + " " + execPath,
		"connect " + sessionProxy.Host,
		"connect " + otherProxy.Host,
		"connect dev",
		"http dev /",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(
		ctx,
		os.Args[0],
		"-test.run=^TestDetachedControlJailedCommandCannotReachSupervisorThroughProxy$",
	)
	cmd.Env = append(
		os.Environ(),
		jailedCommandProbesEnv+"="+strings.Join(probes, ";"),
		"HTTP_PROXY="+sess.ProxyURL(),
		"HTTPS_PROXY="+sess.ProxyURL(),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("jailed command probe failed: %v\n%s", err, out)
	}
	results := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		probe, status, ok := strings.Cut(strings.TrimPrefix(line, "probe "), " => ")
		if ok && strings.HasPrefix(line, "probe ") {
			results[probe] = status
		}
	}
	for _, probe := range probes {
		status, ok := results[probe]
		if !ok {
			t.Fatalf("no result for probe %q in output:\n%s", probe, out)
		}
		want := "403"
		if strings.Contains(probe, " dev") {
			want = "200"
		}
		if !strings.Contains(status, " "+want+" ") {
			t.Fatalf("probe %q status=%q, want %s\n%s", probe, status, want, out)
		}
	}
}

// runJailedCommandProbes is the command side of the test above. It reaches
// the network only through the proxy named by HTTPS_PROXY and prints one
// status line per probe.
func runJailedCommandProbes(spec string) {
	dev, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("probe setup => listen dev server: %v\n", err)
		os.Exit(1)
	}
	devServer := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "dev")
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = devServer.Serve(dev) }()
	proxy, err := url.Parse(os.Getenv("HTTPS_PROXY"))
	if err != nil || proxy.Host == "" {
		fmt.Printf("probe setup => bad HTTPS_PROXY %q: %v\n", os.Getenv("HTTPS_PROXY"), err)
		os.Exit(1)
	}
	for _, probe := range strings.Split(spec, ";") {
		fields := strings.Fields(probe)
		target := fields[1]
		if target == "dev" {
			target = dev.Addr().String()
		}
		var request string
		switch fields[0] {
		case "connect":
			request = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
		case "http":
			request = "POST http://" + target + fields[2] + " HTTP/1.1\r\nHost: " + target +
				"\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
		}
		fmt.Printf("probe %s => %s\n", probe, proxyStatusLine(proxy.Host, request))
	}
	_ = devServer.Close()
	os.Exit(0)
}

func proxyStatusLine(proxyAddr, request string) string {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return "dial error: " + err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		return "write error: " + err.Error()
	}
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "read error: " + err.Error()
	}
	return strings.TrimSpace(status) + " "
}

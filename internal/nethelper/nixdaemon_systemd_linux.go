//go:build linux

package nethelper

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// systemdNixDaemonUnits runs daemon units as transient systemd units. The
// helper talks to systemd through its private root socket, so it needs no
// extra capabilities and never creates cgroups or socket files itself.
type systemdNixDaemonUnits struct {
	systemdRun string
	systemctl  string
}

func (u systemdNixDaemonUnits) run(
	ctx context.Context,
	path string,
	args ...string,
) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/var/empty", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return out, fmt.Errorf("%s %s: %w: %s", filepath.Base(path), args[0], err, msg)
		}
		return out, fmt.Errorf("%s %s: %w", filepath.Base(path), args[0], err)
	}
	return out, nil
}

// nixDaemonSocketFDName is the LISTEN_FDNAMES entry nix-daemon accepts.
// Since Nix 2.35 it ignores socket-activated fds with any other name, so
// without it the daemon never accepts a connection. Older Nix ignores the
// name.
const nixDaemonSocketFDName = "nix-daemon.socket"

// systemdRunArgs builds the systemd-run invocation for a daemon unit pair.
// systemd creates the socket with the session user's ownership and mode 0600
// and passes it to the service under the fd name nix-daemon expects. The
// service's own IP firewall allows only loopback, below the AgentSH
// proxy-only gate, so the daemon cannot reach the network directly even
// before that gate is attached.
func systemdRunArgs(spec nixDaemonUnitSpec) []string {
	args := []string{
		"--quiet",
		"--collect",
		"--no-ask-password",
		"--unit=" + spec.Base,
		"--description=" + spec.Description,
		"--socket-property=ListenStream=" + spec.SocketPath,
		"--socket-property=SocketUser=" + strconv.FormatUint(uint64(spec.SocketUID), 10),
		"--socket-property=SocketGroup=" + strconv.FormatUint(uint64(spec.SocketGID), 10),
		"--socket-property=SocketMode=0600",
		"--socket-property=DirectoryMode=0755",
		"--socket-property=RemoveOnStop=yes",
		"--socket-property=FileDescriptorName=" + nixDaemonSocketFDName,
		"--property=Type=exec",
		"--property=KillMode=control-group",
		"--property=TimeoutStopSec=10s",
		"--property=Restart=no",
		"--property=Delegate=no",
		"--property=IPAddressDeny=any",
		"--property=IPAddressAllow=localhost",
	}
	if len(spec.SocketStartPre) > 0 {
		args = append(args,
			"--socket-property=ExecStartPre="+strings.Join(spec.SocketStartPre, " "))
	}
	if len(spec.SocketStopPost) > 0 {
		args = append(args,
			"--socket-property=ExecStopPost=-"+strings.Join(spec.SocketStopPost, " "))
	}
	if spec.PartOf != "" {
		args = append(args,
			"--property=PartOf="+spec.PartOf,
			"--socket-property=PartOf="+spec.PartOf,
		)
	}
	if spec.BindsTo != "" {
		args = append(args,
			"--property=BindsTo="+spec.BindsTo,
			"--socket-property=BindsTo="+spec.BindsTo,
		)
	}
	args = append(args, "--")
	return append(args, spec.ExecStart...)
}

func (u systemdNixDaemonUnits) Start(ctx context.Context, spec nixDaemonUnitSpec) error {
	if _, err := u.run(ctx, u.systemdRun, systemdRunArgs(spec)...); err != nil {
		return err
	}
	// systemd-run starts only the socket. Start the service now so its cgroup
	// exists and can be gated before any client connects.
	_, err := u.run(ctx, u.systemctl, "start", "--no-ask-password", spec.Base+".service")
	return err
}

func (u systemdNixDaemonUnits) Inspect(ctx context.Context, base string) (int, string, error) {
	out, err := u.run(ctx, u.systemctl,
		"show", "--no-pager",
		"--property=MainPID", "--property=ControlGroup", "--property=ActiveState",
		base+".service",
	)
	if err != nil {
		return 0, "", err
	}
	props := parseSystemdProperties(out)
	if state := props["ActiveState"]; state != "active" && state != "activating" {
		return 0, "", fmt.Errorf("nix daemon unit is %s", state)
	}
	pid, err := strconv.Atoi(props["MainPID"])
	if err != nil {
		return 0, "", fmt.Errorf("parse MainPID: %w", err)
	}
	return pid, props["ControlGroup"], nil
}

func (u systemdNixDaemonUnits) Stop(ctx context.Context, base string) error {
	var units []string
	for _, unit := range []string{base + ".socket", base + ".service"} {
		out, err := u.run(ctx, u.systemctl, "show", "--no-pager", "--property=LoadState", unit)
		if err != nil {
			return err
		}
		if state := parseSystemdProperties(out)["LoadState"]; state != "" &&
			state != "not-found" {
			units = append(units, unit)
		}
	}
	if len(units) == 0 {
		return nil
	}
	// KillMode=control-group kills the daemon, its workers and builders, with
	// SIGKILL after TimeoutStopSec. RemoveOnStop removes the socket file.
	if _, err := u.run(ctx, u.systemctl,
		append([]string{"stop", "--no-ask-password"}, units...)...); err != nil {
		return err
	}
	_, _ = u.run(ctx, u.systemctl,
		append([]string{"reset-failed", "--no-ask-password"}, units...)...)
	out, err := u.run(ctx, u.systemctl,
		"show", "--no-pager", "--property=ActiveState", base+".service")
	if err != nil {
		return err
	}
	if state := parseSystemdProperties(out)["ActiveState"]; state != "" &&
		state != "inactive" && state != "failed" {
		return fmt.Errorf("nix daemon unit is still %s after stop", state)
	}
	return nil
}

func (u systemdNixDaemonUnits) List(ctx context.Context, pattern string) ([]string, error) {
	out, err := u.run(ctx, u.systemctl,
		"list-units", "--all", "--plain", "--no-legend", "--no-pager",
		"--type=service,socket", pattern+".service", pattern+".socket",
	)
	if err != nil {
		return nil, err
	}
	return parseNixDaemonUnitList(out), nil
}

func (u systemdNixDaemonUnits) Owner(ctx context.Context, base string) (string, error) {
	out, err := u.run(ctx, u.systemctl,
		"show", "--no-pager", "--property=BindsTo", "--property=PartOf",
		base+".service", base+".socket",
	)
	if err != nil {
		return "", err
	}
	return parseNixDaemonOwner(out), nil
}

// parseNixDaemonOwner returns the first helper service named by BindsTo or
// PartOf in systemctl show output for a daemon's units.
func parseNixDaemonOwner(out []byte) string {
	for _, key := range []string{"BindsTo", "PartOf"} {
		for _, line := range strings.Split(string(out), "\n") {
			value, ok := strings.CutPrefix(strings.TrimSpace(line), key+"=")
			if !ok {
				continue
			}
			for _, unit := range strings.Fields(value) {
				if strings.HasSuffix(unit, ".service") {
					return unit
				}
			}
		}
	}
	return ""
}

func (u systemdNixDaemonUnits) Active(ctx context.Context, unit string) (bool, error) {
	out, err := u.run(ctx, u.systemctl, "show", "--no-pager", "--property=ActiveState", unit)
	if err != nil {
		return false, err
	}
	switch parseSystemdProperties(out)["ActiveState"] {
	case "active", "activating", "reloading":
		return true, nil
	default:
		return false, nil
	}
}

func parseNixDaemonUnitList(out []byte) []string {
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		name := strings.TrimPrefix(fields[0], "●")
		if name == "" && len(fields) > 1 {
			name = fields[1]
		}
		if !strings.HasPrefix(name, nixDaemonUnitPrefix) {
			continue
		}
		base := strings.TrimSuffix(strings.TrimSuffix(name, ".service"), ".socket")
		seen[base] = struct{}{}
	}
	bases := make([]string, 0, len(seen))
	for base := range seen {
		bases = append(bases, base)
	}
	sort.Strings(bases)
	return bases
}

func parseSystemdProperties(out []byte) map[string]string {
	props := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			props[key] = value
		}
	}
	return props
}

// abstractNixDaemonGate releases a wrapper waiting on an abstract socket.
type abstractNixDaemonGate struct {
	// peerUID is the uid the wrapper must run as. Production uses 0.
	peerUID uint32
}

func (g abstractNixDaemonGate) Release(
	ctx context.Context,
	name string,
	mainPID int,
	cgroupID uint64,
) error {
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	var conn *net.UnixConn
	for {
		addr := &net.UnixAddr{Name: nixDaemonGateAddress(name), Net: "unix"}
		c, err := net.DialUnix("unix", nil, addr)
		if err == nil {
			conn = c
			break
		}
		// The wrapper may not be listening yet right after exec.
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("connect to nix daemon gate: %w", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer conn.Close()
	// Abstract names are reachable by anyone on the host. Release only the
	// unit's main process, the one whose cgroup was just gated.
	cred := unixPeerCred(conn)
	if cred == nil || int(cred.Pid) != mainPID || cred.Uid != g.peerUID {
		return fmt.Errorf("nix daemon gate is not held by the unit's main process")
	}
	_ = conn.SetDeadline(deadline)
	if _, err := fmt.Fprintf(conn, "release %d\n", cgroupID); err != nil {
		return fmt.Errorf("write nix daemon gate: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return fmt.Errorf("read nix daemon gate: %w", err)
	}
	if line != "ready\n" {
		return fmt.Errorf("nix daemon gate answered %q", strings.TrimSpace(line))
	}
	return nil
}

func unixPeerCred(conn *net.UnixConn) *unix.Ucred {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	var cred *unix.Ucred
	_ = raw.Control(func(fd uintptr) {
		cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return cred
}

// NixDaemonExecOptions configures the wrapper that runs as the daemon unit's
// main process.
type NixDaemonExecOptions struct {
	Gate          string
	HelperPID     int
	NixDaemonPath string
	Proxy         string
	SocketPath    string
	Timeout       time.Duration
	// ExtraSandboxPaths are added to the daemon's extra-sandbox-paths.
	ExtraSandboxPaths []string
	// PeerUID is the uid the gate accepts. Production uses 0.
	PeerUID uint32
	// OwnCgroupID returns the wrapper's cgroup id. Nil reads /proc/self/cgroup.
	OwnCgroupID func() (uint64, error)
}

// WaitNixDaemonGate blocks until the helper that started the unit releases
// the gate for this process's cgroup, which it does only after attaching the
// eBPF gate to that cgroup. If the gate is not released in time, or names a
// different cgroup, nix-daemon never runs.
func WaitNixDaemonGate(opts NixDaemonExecOptions) error {
	if err := validateID("gate", opts.Gate); err != nil {
		return err
	}
	if opts.HelperPID <= 0 {
		return fmt.Errorf("helper pid is required")
	}
	if opts.OwnCgroupID == nil {
		opts.OwnCgroupID = ownCgroupID
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ln, err := net.ListenUnix(
		"unix",
		&net.UnixAddr{Name: nixDaemonGateAddress(opts.Gate), Net: "unix"},
	)
	if err != nil {
		return fmt.Errorf("listen on nix daemon gate: %w", err)
	}
	defer ln.Close()
	deadline := time.Now().Add(timeout)
	if err := ln.SetDeadline(deadline); err != nil {
		return err
	}
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return fmt.Errorf("wait for nix daemon gate: %w", err)
		}
		released, err := serveNixDaemonGateConn(conn, opts, deadline)
		_ = conn.Close()
		if err != nil {
			return err
		}
		if released {
			return nil
		}
	}
}

func serveNixDaemonGateConn(
	conn *net.UnixConn,
	opts NixDaemonExecOptions,
	deadline time.Time,
) (bool, error) {
	cred := unixPeerCred(conn)
	if cred == nil || cred.Uid != opts.PeerUID || int(cred.Pid) != opts.HelperPID {
		// Anyone on the host can reach an abstract socket. Only the helper that
		// started this unit may release it.
		return false, nil
	}
	_ = conn.SetDeadline(deadline)
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return false, nil
	}
	idText, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "release ")
	if !ok {
		return false, nil
	}
	gated, err := strconv.ParseUint(idText, 10, 64)
	if err != nil || gated == 0 {
		return false, nil
	}
	own, err := opts.OwnCgroupID()
	if err != nil || own != gated {
		// The helper gated another cgroup, for example the one of an earlier
		// main process of this unit. This cgroup may have no policy entry.
		_, _ = conn.Write([]byte("wrong-cgroup\n"))
		return false, fmt.Errorf("nix daemon gate released for cgroup %d, not this cgroup", gated)
	}
	if _, err := conn.Write([]byte("ready\n")); err != nil {
		return false, fmt.Errorf("acknowledge nix daemon gate: %w", err)
	}
	return true, nil
}

func ownCgroupID() (uint64, error) {
	resolver := kernelCgroupResolver{}
	path, err := resolver.CgroupPathForPID(os.Getpid())
	if err != nil {
		return 0, err
	}
	return resolver.CgroupID(path)
}

// ExecNixDaemon waits for the gate and then replaces the wrapper with
// nix-daemon, keeping the systemd-passed listening socket.
func ExecNixDaemon(opts NixDaemonExecOptions) error {
	if os.Getenv("LISTEN_FDS") != "1" ||
		os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return fmt.Errorf("nix daemon wrapper requires exactly one systemd socket")
	}
	if err := ValidateTrustedExecutable(opts.NixDaemonPath); err != nil {
		return err
	}
	if err := ValidateNixDaemonExtraSandboxPaths(opts.ExtraSandboxPaths); err != nil {
		return err
	}
	proxy, err := parseLoopbackProxy(opts.Proxy)
	if err != nil {
		return err
	}
	if err := WaitNixDaemonGate(opts); err != nil {
		return err
	}
	caBundle := ""
	if info, err := os.Stat(
		"/etc/ssl/certs/ca-certificates.crt",
	); err == nil &&
		info.Mode().IsRegular() {
		caBundle = "/etc/ssl/certs/ca-certificates.crt"
	}
	env := NixDaemonEnvironment(
		opts.NixDaemonPath,
		opts.SocketPath,
		proxy,
		caBundle,
		opts.ExtraSandboxPaths,
	)
	env = append(env, "LISTEN_FDS=1", "LISTEN_PID="+strconv.Itoa(os.Getpid()))
	if names := os.Getenv("LISTEN_FDNAMES"); names != "" {
		env = append(env, "LISTEN_FDNAMES="+names)
	}
	// nix is a multi-call binary that dispatches on argv[0].
	return syscall.Exec(opts.NixDaemonPath, []string{"nix-daemon", "--daemon"}, env)
}

// nixDaemonSocketLayout checks the fixed <socketDir>/<uid>/<session key>/socket
// layout and returns the clean socket dir and the uid and key components.
func nixDaemonSocketLayout(socketDir, socketPath string) (string, string, string, error) {
	socketDir = filepath.Clean(strings.TrimSpace(socketDir))
	socketPath = strings.TrimSpace(socketPath)
	if !filepath.IsAbs(socketDir) || socketDir == "/" {
		return "", "", "", fmt.Errorf("socket dir must be absolute and not /")
	}
	if filepath.Clean(socketPath) != socketPath {
		return "", "", "", fmt.Errorf("socket path %q must be clean", socketPath)
	}
	rel, err := filepath.Rel(socketDir, socketPath)
	if err != nil {
		return "", "", "", err
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) != 3 || parts[2] != "socket" {
		return "", "", "", fmt.Errorf(
			"%s is not a session nix daemon socket below %s",
			socketPath,
			socketDir,
		)
	}
	if _, err := strconv.ParseUint(parts[0], 10, 32); err != nil {
		return "", "", "", fmt.Errorf("%s has no uid component", socketPath)
	}
	if len(parts[1]) != 32 || strings.Trim(parts[1], "0123456789abcdef") != "" {
		return "", "", "", fmt.Errorf("%s has no session key component", socketPath)
	}
	return socketDir, parts[0], parts[1], nil
}

// PrepareNixDaemonSocketDir runs as root in ExecStartPre of a daemon's socket
// unit, before systemd creates the socket. It creates <socketDir>, <uid> and
// the session directory with mode 0755 where they are missing, and checks
// that every directory from / down to the session directory is a real
// directory owned by root that no other user can write. The walk uses
// O_NOFOLLOW at every step, so a symlink anywhere on the path is refused.
// Once the check passes, only root can change the path, so systemd's own
// lookup when it binds the socket resolves to the same directories. No NixOS
// tmpfiles rule is needed.
func PrepareNixDaemonSocketDir(socketDir, socketPath string) error {
	return prepareNixDaemonSocketDir("/", socketDir, socketPath, 0)
}

// prepareNixDaemonSocketDir walks from top, which must be an ancestor of
// socketDir. Production uses / and root. Tests use a private directory and
// their own uid.
func prepareNixDaemonSocketDir(top, socketDir, socketPath string, owner uint32) error {
	socketDir, uidPart, keyPart, err := nixDaemonSocketLayout(socketDir, socketPath)
	if err != nil {
		return err
	}
	top = filepath.Clean(top)
	rel, err := filepath.Rel(top, socketDir)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("socket dir %s is not below %s", socketDir, top)
	}
	names := append(strings.Split(rel, string(filepath.Separator)), uidPart, keyPart)
	// The socket dir itself and the two per-session levels may be created.
	// Its parents must already exist.
	createFrom := len(names) - 3

	fd, err := unix.Open(top, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", top, err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := checkNixDaemonSocketDirFD(fd, top, owner); err != nil {
		return err
	}
	path := top
	for i, name := range names {
		path = filepath.Join(path, name)
		created := false
		if i >= createFrom {
			switch err := unix.Mkdirat(fd, name, 0o755); {
			case err == nil:
				created = true
			case errors.Is(err, unix.EEXIST):
			default:
				return fmt.Errorf("create %s: %w", path, err)
			}
		}
		next, err := unix.Openat(
			fd,
			name,
			unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,
			0,
		)
		if err != nil {
			return fmt.Errorf("open %s without following symlinks: %w", path, err)
		}
		_ = unix.Close(fd)
		fd = next
		if created {
			// The umask may have cleared the bits other users need to reach
			// their socket.
			if err := unix.Fchmod(fd, 0o755); err != nil {
				return fmt.Errorf("chmod %s: %w", path, err)
			}
		}
		if err := checkNixDaemonSocketDirFD(fd, path, owner); err != nil {
			return err
		}
	}
	return nil
}

func checkNixDaemonSocketDirFD(fd int, path string, owner uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != owner || st.Mode&0o022 != 0 {
		return fmt.Errorf(
			"nix daemon socket directory %s must be a directory owned by uid %d "+
				"that only its owner can write (mode %#o, uid %d)",
			path, owner, st.Mode&0o7777, st.Uid,
		)
	}
	return nil
}

// RemoveNixDaemonSocketDir removes the per-session directory of a daemon
// socket after systemd removed the socket. It only touches directories of the
// fixed <socketDir>/<uid>/<session key>/socket layout and never recurses.
func RemoveNixDaemonSocketDir(socketDir, socketPath string) error {
	socketPath = strings.TrimSpace(socketPath)
	if _, _, _, err := nixDaemonSocketLayout(socketDir, socketPath); err != nil {
		return err
	}
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(filepath.Dir(socketPath)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ValidateTrustedExecutable accepts only an immutable, root-owned executable
// in the Nix store. path may be a store symlink, such as bin/nix-daemon -> nix.
func ValidateTrustedExecutable(path string) error {
	path = strings.TrimSpace(path)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("executable path %q must be absolute and clean", path)
	}
	if !strings.HasPrefix(path, "/nix/store/") {
		return fmt.Errorf("executable %q must be in the Nix store", path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve executable %q: %w", path, err)
	}
	if !strings.HasPrefix(resolved, "/nix/store/") {
		return fmt.Errorf("executable %q resolves outside the Nix store", path)
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return fmt.Errorf("stat executable %q: %w", resolved, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 ||
		info.Mode().Perm()&0o111 == 0 || !ok || stat == nil || stat.Uid != 0 {
		return fmt.Errorf("executable %q has unsafe type, mode, or ownership", resolved)
	}
	return nil
}

// HelperServiceUnit returns the systemd service unit the current process runs
// in, or "" when it is not directly in a service cgroup.
func HelperServiceUnit() string {
	path, err := (kernelCgroupResolver{}).CgroupPathForPID(os.Getpid())
	if err != nil {
		return ""
	}
	base := filepath.Base(path)
	if strings.HasSuffix(base, ".service") {
		return base
	}
	return ""
}

package nethelper

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/agentsh/agentsh/internal/nixdaemonsocket"
)

// DefaultNixDaemonSocketDir is the root-owned directory below which the helper
// places per-session Nix daemon sockets.
const DefaultNixDaemonSocketDir = nixdaemonsocket.DefaultDir

// nixDaemonUnitPrefix names every transient unit that hosts a per-session Nix
// daemon. The uid component lets each per-user helper sweep only its own units.
const nixDaemonUnitPrefix = "agentsh-nixd-"

// NixDaemonForcedSettings are appended to the session daemon's NIX_CONFIG.
// They override the host nix.conf: only root is trusted, builds stay
// sandboxed and local, and Nix does not create child cgroups that would escape
// the exact-cgroup eBPF policy lookup.
var NixDaemonForcedSettings = []string{
	"trusted-users = root",
	"sandbox = true",
	"sandbox-fallback = false",
	"use-cgroups = false",
	"builders = ",
}

// NixDaemonSessionKey is the fixed-length path and unit component for a
// session. Hashing keeps socket paths short and free of session-ID syntax.
func NixDaemonSessionKey(sessionID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(sessionID)))
	return hex.EncodeToString(sum[:16])
}

// NixDaemonSocketPath is the per-session daemon socket for a user's session.
func NixDaemonSocketPath(baseDir string, uid uint32, sessionID string) string {
	if strings.TrimSpace(baseDir) == "" {
		baseDir = DefaultNixDaemonSocketDir
	}
	return filepath.Join(
		filepath.Clean(baseDir),
		strconv.FormatUint(uint64(uid), 10),
		NixDaemonSessionKey(sessionID),
		"socket",
	)
}

// NixDaemonUnitBase is the transient socket/service unit name without suffix.
func NixDaemonUnitBase(uid uint32, sessionID string) string {
	return nixDaemonUnitPrefix + strconv.FormatUint(uint64(uid), 10) + "-" +
		NixDaemonSessionKey(sessionID)
}

// nixDaemonUnitPattern matches all daemon units of one helper uid.
func nixDaemonUnitPattern(uid uint32) string {
	return nixDaemonUnitPrefix + strconv.FormatUint(uint64(uid), 10) + "-*"
}

// ValidateNixDaemonExtraSandboxPaths rejects paths that are not absolute and
// clean, are the root directory, or would break the space-separated
// extra-sandbox-paths setting (whitespace, control characters or '=').
func ValidateNixDaemonExtraSandboxPaths(paths []string) error {
	for _, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == string(filepath.Separator) ||
			strings.ContainsFunc(p, func(r rune) bool {
				return r == '=' || unicode.IsSpace(r) || unicode.IsControl(r)
			}) {
			return fmt.Errorf(
				"extra sandbox path %q must be absolute, clean, and free of spaces or '='",
				p,
			)
		}
	}
	return nil
}

// NixDaemonConfig returns the NIX_CONFIG value for a session daemon. The
// extra sandbox paths come only from the helper's own operator flags.
func NixDaemonConfig(extraSandboxPaths []string) string {
	lines := append([]string(nil), NixDaemonForcedSettings...)
	if len(extraSandboxPaths) > 0 {
		lines = append(lines, "extra-sandbox-paths = "+strings.Join(extraSandboxPaths, " "))
	}
	return strings.Join(lines, "\n") + "\n"
}

// NixDaemonEnvironment is the complete environment of a session daemon. The
// proxy variables make builtin:fetchurl, substituters and fixed-output
// derivations that list them in impureEnvVars use the session proxy.
// caBundle is optional.
func NixDaemonEnvironment(
	daemonPath string,
	socketPath string,
	proxy netip.AddrPort,
	caBundle string,
	extraSandboxPaths []string,
) []string {
	proxyURL := "http://" + proxy.String()
	env := []string{
		"PATH=" + filepath.Dir(daemonPath),
		"NIX_CONFIG=" + NixDaemonConfig(extraSandboxPaths),
		"NIX_DAEMON_SOCKET_PATH=" + socketPath,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
	}
	if strings.TrimSpace(caBundle) != "" {
		env = append(env, "NIX_SSL_CERT_FILE="+caBundle, "CURL_CA_BUNDLE="+caBundle)
	}
	return env
}

// StartNixDaemonRequest asks the helper to start the session's Nix daemon in
// a helper-owned cgroup with the session's proxy-only network gate. The helper
// selects the binary, socket path, cgroup and unit; the client only names the
// session and its exact loopback proxy endpoint.
type StartNixDaemonRequest struct {
	ProtocolVersion          int            `json:"protocol_version,omitempty"`
	RequestID                string         `json:"request_id,omitempty"`
	SessionID                string         `json:"session_id"`
	HelperInstanceCredential string         `json:"helper_instance_credential"`
	SupervisorPID            int            `json:"supervisor_pid"`
	SupervisorCgroupPath     string         `json:"supervisor_cgroup_path"`
	Proxy                    *ProxyEndpoint `json:"proxy"`
}

func (r StartNixDaemonRequest) ids() (string, string) {
	return strings.TrimSpace(r.RequestID), strings.TrimSpace(r.SessionID)
}

// Validate rejects malformed start requests.
func (r StartNixDaemonRequest) Validate() error {
	if err := validateProtocolVersion(r.ProtocolVersion); err != nil {
		return err
	}
	if err := validateID("session_id", r.SessionID); err != nil {
		return err
	}
	if r.RequestID != "" {
		if err := validateID("request_id", r.RequestID); err != nil {
			return err
		}
	}
	if r.SupervisorPID <= 0 {
		return fmt.Errorf("supervisor_pid is required")
	}
	if strings.TrimSpace(r.HelperInstanceCredential) == "" {
		return fmt.Errorf("helper_instance_credential is required")
	}
	if err := validateWireCredential(
		"helper_instance_credential",
		r.HelperInstanceCredential,
	); err != nil {
		return err
	}
	if err := validateCgroupPath(
		"supervisor_cgroup_path",
		r.SupervisorCgroupPath,
		true,
	); err != nil {
		return err
	}
	if r.Proxy == nil {
		return fmt.Errorf("proxy is required")
	}
	return r.Proxy.Validate()
}

// NixDaemonResponseHeader is shared by the start and stop responses.
type NixDaemonResponseHeader struct {
	ProtocolVersion int    `json:"protocol_version,omitempty"`
	RequestID       string `json:"request_id,omitempty"`
	SessionID       string `json:"session_id,omitempty"`
	OK              bool   `json:"ok"`
	Error           string `json:"error,omitempty"`
}

func (h *NixDaemonResponseHeader) header() *NixDaemonResponseHeader { return h }

// StartNixDaemonResponse reports the started daemon. DaemonID is an opaque
// helper-selected handle required to stop it.
type StartNixDaemonResponse struct {
	NixDaemonResponseHeader
	DaemonID   string `json:"daemon_id,omitempty"`
	SocketPath string `json:"socket_path,omitempty"`
	Unit       string `json:"unit,omitempty"`
	CgroupID   uint64 `json:"cgroup_id,omitempty"`
}

// StopNixDaemonRequest asks the helper to stop the session's Nix daemon.
type StopNixDaemonRequest struct {
	ProtocolVersion          int    `json:"protocol_version,omitempty"`
	RequestID                string `json:"request_id,omitempty"`
	SessionID                string `json:"session_id"`
	HelperInstanceCredential string `json:"helper_instance_credential"`
	SupervisorPID            int    `json:"supervisor_pid"`
	DaemonID                 string `json:"daemon_id"`
}

func (r StopNixDaemonRequest) ids() (string, string) {
	return strings.TrimSpace(r.RequestID), strings.TrimSpace(r.SessionID)
}

// Validate rejects malformed stop requests.
func (r StopNixDaemonRequest) Validate() error {
	if err := validateProtocolVersion(r.ProtocolVersion); err != nil {
		return err
	}
	if err := validateID("session_id", r.SessionID); err != nil {
		return err
	}
	if r.RequestID != "" {
		if err := validateID("request_id", r.RequestID); err != nil {
			return err
		}
	}
	if r.SupervisorPID <= 0 {
		return fmt.Errorf("supervisor_pid is required")
	}
	if strings.TrimSpace(r.HelperInstanceCredential) == "" {
		return fmt.Errorf("helper_instance_credential is required")
	}
	if err := validateWireCredential(
		"helper_instance_credential",
		r.HelperInstanceCredential,
	); err != nil {
		return err
	}
	return validateID("daemon_id", r.DaemonID)
}

// StopNixDaemonResponse reports whether the daemon and its cgroup are gone.
type StopNixDaemonResponse struct {
	NixDaemonResponseHeader
}

// DecodeStartNixDaemonRequestJSON strictly decodes and validates a start request.
func DecodeStartNixDaemonRequestJSON(data []byte) (StartNixDaemonRequest, error) {
	var req StartNixDaemonRequest
	if err := decodeStrictJSON(data, &req); err != nil {
		return req, err
	}
	return req, req.Validate()
}

// DecodeStopNixDaemonRequestJSON strictly decodes and validates a stop request.
func DecodeStopNixDaemonRequestJSON(data []byte) (StopNixDaemonRequest, error) {
	var req StopNixDaemonRequest
	if err := decodeStrictJSON(data, &req); err != nil {
		return req, err
	}
	return req, req.Validate()
}

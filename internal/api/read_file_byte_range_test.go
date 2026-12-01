package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
	"github.com/agentsh/agentsh/pkg/types"
)

type byteRangeFixture struct {
	app       *App
	sess      *session.Session
	handler   http.Handler
	workspace string
}

func newByteRangeFixture(t *testing.T) byteRangeFixture {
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
	return byteRangeFixture{app: app, sess: sess, handler: app.Router(), workspace: workspace}
}

func (f byteRangeFixture) read(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+f.sess.ID+"/tools/read_file",
		strings.NewReader(body),
	))
	return recorder
}

func (f byteRangeFixture) readRange(t *testing.T, body string) map[string]any {
	t.Helper()
	recorder := f.read(t, body)
	if recorder.Code != http.StatusOK {
		t.Fatalf("read_file status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	return resultMap(t, decodeToolResponse(t, recorder.Body.Bytes()))
}

func byteRangeContent(t *testing.T, result map[string]any) string {
	t.Helper()
	if result["encoding"] != "base64" {
		t.Fatalf("encoding = %v", result["encoding"])
	}
	encoded, _ := result["content"].(string)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode content %q: %v", encoded, err)
	}
	return string(decoded)
}

func statIdentity(t *testing.T, path string) (device, inode float64) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	return float64(stat.Dev), float64(stat.Ino)
}

func TestReadFileByteRange_ReadsWindowWithIdentity(t *testing.T) {
	f := newByteRangeFixture(t)
	path := filepath.Join(f.workspace, "app.log")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	device, inode := statIdentity(t, path)

	result := f.readRange(t, `{"path":"app.log","byte_offset":2,"max_bytes":4}`)
	if got := byteRangeContent(t, result); got != "2345" {
		t.Fatalf("content = %q", got)
	}
	if result["path"] != "/workspace/app.log" || result["real_path"] != path ||
		result["size"] != float64(10) || result["byte_offset"] != float64(2) ||
		result["next_byte_offset"] != float64(6) || result["eof"] != false ||
		result["device"] != device || result["inode"] != inode {
		t.Fatalf("window result = %#v", result)
	}

	result = f.readRange(t, `{"path":"app.log","byte_offset":6,"max_bytes":100}`)
	if got := byteRangeContent(t, result); got != "6789" ||
		result["next_byte_offset"] != float64(10) || result["eof"] != true {
		t.Fatalf("tail result = %#v", result)
	}

	// Binary bytes are returned raw; the default window reads to the end.
	if err := os.WriteFile(path, []byte{0xff, 0x00, 'a'}, 0o600); err != nil {
		t.Fatal(err)
	}
	result = f.readRange(t, `{"path":"app.log","byte_offset":0}`)
	if got := byteRangeContent(t, result); got != "\xff\x00a" || result["eof"] != true ||
		result["max_bytes"] != float64(defaultToolReadLimitBytes) {
		t.Fatalf("binary result = %#v", result)
	}
}

func TestReadFileByteRange_OffsetAtOrPastEOF(t *testing.T) {
	f := newByteRangeFixture(t)
	path := filepath.Join(f.workspace, "app.log")
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []string{"5", "40"} {
		result := f.readRange(t, `{"path":"app.log","byte_offset":`+offset+`}`)
		if got := byteRangeContent(t, result); got != "" || result["eof"] != true ||
			result["size"] != float64(5) || result["next_byte_offset"] != result["byte_offset"] {
			t.Fatalf("offset %s result = %#v", offset, result)
		}
	}
}

func TestReadFileByteRange_RotationChangesInode(t *testing.T) {
	f := newByteRangeFixture(t)
	path := filepath.Join(f.workspace, "app.log")
	if err := os.WriteFile(path, []byte("old contents\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := f.readRange(t, `{"path":"app.log","byte_offset":0}`)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	after := f.readRange(t, `{"path":"app.log","byte_offset":0}`)
	if before["inode"] == after["inode"] {
		t.Fatalf("inode unchanged across rotation: %v", before["inode"])
	}
	if _, inode := statIdentity(t, path); after["inode"] != inode {
		t.Fatalf("rotated inode = %v, want %v", after["inode"], inode)
	}
	if got := byteRangeContent(t, after); got != "new\n" || after["size"] != float64(4) {
		t.Fatalf("rotated result = %#v", after)
	}
}

func TestReadFileByteRange_PolicyDenialStillApplies(t *testing.T) {
	f := newByteRangeFixture(t)
	secret := filepath.Join(f.workspace, "secret.log")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "byte-range-deny",
		FileRules: []policy.FileRule{
			{
				Name:       "deny-secret",
				Paths:      []string{"/**/secret.log"},
				Operations: []string{"read"},
				Decision:   "deny",
			},
			{
				Name:       "allow-all",
				Paths:      []string{"/**"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
		},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	f.app.SwapPolicy(engine)

	recorder := f.read(t, `{"path":"secret.log","byte_offset":0}`)
	response := decodeToolResponse(t, recorder.Body.Bytes())
	if recorder.Code != http.StatusForbidden || response.OK ||
		response.Code != toolErrorPolicyDenied || response.Result != nil {
		t.Fatalf("denied status = %d body = %s", recorder.Code, recorder.Body.String())
	}
}

func TestReadFileByteRange_RejectsInvalidRequests(t *testing.T) {
	f := newByteRangeFixture(t)
	if err := os.WriteFile(filepath.Join(f.workspace, "app.log"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(f.workspace, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"path":"app.log","byte_offset":-1}`,
		`{"path":"app.log","byte_offset":0,"offset":2}`,
		`{"path":"app.log","byte_offset":0,"limit":2}`,
		`{"path":"app.log","byte_offset":"0"}`,
		`{"path":"dir","byte_offset":0}`,
	} {
		recorder := f.read(t, body)
		response := decodeToolResponse(t, recorder.Body.Bytes())
		if recorder.Code != http.StatusBadRequest || response.OK ||
			response.Code != toolErrorInvalidRequest {
			t.Fatalf("%s: status = %d body = %s", body, recorder.Code, recorder.Body.String())
		}
	}
}

func TestReadFileByteRange_SessionMetadataAdvertisesByteRange(t *testing.T) {
	f := newByteRangeFixture(t)
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(
		recorder,
		httptest.NewRequest(http.MethodGet, "/api/v1/sessions/"+f.sess.ID, nil),
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("get session status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var snapshot types.Session
	if err := json.Unmarshal(recorder.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.ReadFile == nil || !snapshot.ReadFile.ByteRange ||
		!snapshot.ReadFile.ExpectIdentity || !snapshot.ReadFile.Lease ||
		!strings.Contains(
			recorder.Body.String(),
			`"read_file":{"byte_range":true,"expect_identity":true,`+
				`"lease":true,"lease_max_ttl_ms":86400000}`,
		) {
		t.Fatalf("session metadata = %s", recorder.Body.String())
	}
}

func rawStatIdentity(t *testing.T, path string) (device, inode uint64) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	return uint64(stat.Dev), stat.Ino
}

func identityReadBody(path string, device, inode uint64) string {
	return fmt.Sprintf(
		`{"path":%q,"byte_offset":0,"expect_device":%d,"expect_inode":%d}`,
		path, device, inode,
	)
}

func TestReadFileByteRange_ExpectedIdentityMatches(t *testing.T) {
	f := newByteRangeFixture(t)
	path := filepath.Join(f.workspace, "app.log")
	if err := os.WriteFile(path, []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	device, inode := rawStatIdentity(t, path)
	result := f.readRange(t, identityReadBody("app.log", device, inode))
	if got := byteRangeContent(t, result); got != "line\n" {
		t.Fatalf("content = %q", got)
	}
}

// A read under the identity of a rotated-away file is refused with the new
// identity and no content.
func TestReadFileByteRange_ExpectedIdentityMismatchReturnsNoContent(t *testing.T) {
	f := newByteRangeFixture(t)
	path := filepath.Join(f.workspace, "app.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldDevice, oldInode := rawStatIdentity(t, path)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newDevice, newInode := rawStatIdentity(t, path)
	if newInode == oldInode {
		t.Skip("filesystem reused the inode")
	}

	recorder := f.read(t, identityReadBody("app.log", oldDevice, oldInode))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	response := decodeToolResponse(t, recorder.Body.Bytes())
	result := resultMap(t, response)
	if response.OK || response.Code != toolErrorFileIdentityChanged ||
		result["device"] != float64(newDevice) || result["inode"] != float64(newInode) ||
		result["path"] != "/workspace/app.log" {
		t.Fatalf("identity mismatch response = %s", recorder.Body.String())
	}
	if _, present := result["content"]; present ||
		strings.Contains(recorder.Body.String(), "bmV3") {
		t.Fatalf("identity mismatch leaked content: %s", recorder.Body.String())
	}
}

// File policy is applied before the identity check.
func TestReadFileByteRange_IdentityCheckFollowsPolicy(t *testing.T) {
	f := newByteRangeFixture(t)
	secret := filepath.Join(f.workspace, "secret.log")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "byte-range-identity-deny",
		FileRules: []policy.FileRule{{
			Name:       "deny-secret",
			Paths:      []string{"/**/secret.log"},
			Operations: []string{"read"},
			Decision:   "deny",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	f.app.SwapPolicy(engine)
	recorder := f.read(t, identityReadBody("secret.log", 1, 1))
	response := decodeToolResponse(t, recorder.Body.Bytes())
	if recorder.Code != http.StatusForbidden || response.Code != toolErrorPolicyDenied ||
		response.Result != nil {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
}

func TestReadFileByteRange_ExpectedIdentityValidation(t *testing.T) {
	f := newByteRangeFixture(t)
	if err := os.WriteFile(filepath.Join(f.workspace, "app.log"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"path":"app.log","byte_offset":0,"expect_device":1}`,
		`{"path":"app.log","byte_offset":0,"expect_inode":1}`,
		`{"path":"app.log","expect_device":1,"expect_inode":1}`,
		`{"path":"app.log","byte_offset":0,"expect_device":-1,"expect_inode":1}`,
	} {
		recorder := f.read(t, body)
		response := decodeToolResponse(t, recorder.Body.Bytes())
		if recorder.Code != http.StatusBadRequest || response.OK ||
			response.Code != toolErrorInvalidRequest {
			t.Fatalf("%s: status = %d body = %s", body, recorder.Code, recorder.Body.String())
		}
	}
}

//go:build linux && cgo

package unix

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// enginePolicy adapts a policy engine to the file handler, as the API's
// wrapper does, without approvals.
type enginePolicy struct{ engine *policy.Engine }

func (p enginePolicy) CheckFile(_ context.Context, path, operation string) FilePolicyDecision {
	dec := p.engine.CheckFile(path, operation)
	return FilePolicyDecision{
		Decision:          string(dec.PolicyDecision),
		EffectiveDecision: string(dec.EffectiveDecision),
		Rule:              dec.Rule,
		Message:           dec.Message,
		CacheOutcome:      FileApprovalCacheNotApplicable,
	}
}

type countingEmitter struct{ events int }

func (e *countingEmitter) AppendEvent(context.Context, types.Event) error {
	e.events++
	return nil
}

func (e *countingEmitter) Publish(types.Event) {}

// nixosTree builds the symlink layout of a NixOS system below root:
// /run/current-system and ~/.nix-profile chains into the store, /etc links
// through /etc/static, and store libraries with and without soname links.
func nixosTree(b *testing.B, root string) map[string]string {
	b.Helper()
	store := filepath.Join(root, "nix", "store")
	home := filepath.Join(root, "home", "u")
	repo := filepath.Join(home, "src", "repo")
	files := []string{
		filepath.Join(store, "c-git", "bin", "git"),
		filepath.Join(store, "e-cacert", "etc", "ssl", "certs", "ca-bundle.crt"),
		filepath.Join(store, "g-ripgrep", "bin", "rg"),
		filepath.Join(store, "h-glibc", "lib", "libc.so.6"),
		filepath.Join(store, "i-zlib", "lib", "libz.so.1.3.1"),
		filepath.Join(repo, ".git", "index"),
	}
	for _, file := range files {
		require.NoError(b, os.MkdirAll(filepath.Dir(file), 0o755))
		require.NoError(b, os.WriteFile(file, []byte("x"), 0o644))
	}
	dirs := []string{
		filepath.Join(store, "a-system"),
		filepath.Join(store, "b-sw", "bin"),
		filepath.Join(store, "d-etc", "etc", "ssl", "certs"),
		filepath.Join(store, "f-user-env", "bin"),
		filepath.Join(root, "run"),
		filepath.Join(root, "etc", "ssl", "certs"),
		filepath.Join(home, ".local", "state", "nix", "profiles"),
	}
	for _, dir := range dirs {
		require.NoError(b, os.MkdirAll(dir, 0o755))
	}
	profiles := filepath.Join(home, ".local", "state", "nix", "profiles")
	links := [][2]string{
		{filepath.Join(store, "b-sw"), filepath.Join(store, "a-system", "sw")},
		{filepath.Join(store, "c-git", "bin", "git"), filepath.Join(store, "b-sw", "bin", "git")},
		{filepath.Join(store, "a-system"), filepath.Join(root, "run", "current-system")},
		{filepath.Join(store, "d-etc", "etc"), filepath.Join(root, "etc", "static")},
		{
			filepath.Join(root, "etc", "static", "ssl", "certs", "ca-certificates.crt"),
			filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt"),
		},
		{
			filepath.Join(store, "e-cacert", "etc", "ssl", "certs", "ca-bundle.crt"),
			filepath.Join(store, "d-etc", "etc", "ssl", "certs", "ca-certificates.crt"),
		},
		{filepath.Join(store, "f-user-env"), filepath.Join(profiles, "profile-12-link")},
		{"profile-12-link", filepath.Join(profiles, "profile")},
		{filepath.Join(profiles, "profile"), filepath.Join(home, ".nix-profile")},
		{
			filepath.Join(store, "g-ripgrep", "bin", "rg"),
			filepath.Join(store, "f-user-env", "bin", "rg"),
		},
		{"libz.so.1.3.1", filepath.Join(store, "i-zlib", "lib", "libz.so.1")},
	}
	for _, link := range links {
		require.NoError(b, os.Symlink(link[0], link[1]))
	}
	return map[string]string{
		"sw-bin":       filepath.Join(root, "run", "current-system", "sw", "bin", "git"),
		"etc-static":   filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt"),
		"nix-profile":  filepath.Join(home, ".nix-profile", "bin", "rg"),
		"profile-miss": filepath.Join(home, ".nix-profile", "bin", "nix"),
		"store-lib":    filepath.Join(store, "h-glibc", "lib", "libc.so.6"),
		"store-soname": filepath.Join(store, "i-zlib", "lib", "libz.so.1"),
		"repo-rel":     ".git/index",
		"repo-dir":     repo,
		"home":         home,
	}
}

// developProcFD does what develop's resolveProcFD did for every path: read
// the tracee's status file to compare its thread group ID.
func developProcFD(pid int, path string) {
	if !strings.HasPrefix(path, "/proc/") && !strings.HasPrefix(path, "/dev/") {
		var fd string
		matchesProcPidFD(pid, path, &fd)
	}
}

// developRequest builds the request the way develop does, without symlink
// targets: the visible path from the raw path and the working directory.
// develop read the tracee's status file twice per open, here and in Prepare.
func developRequest(pid int, nr int32, args FileArgs) (FileRequest, error) {
	raw, err := readPathname(pid, args.PathPtr, maxTraceePathnameLen)
	if err != nil {
		return FileRequest{}, err
	}
	path := filepath.Clean(raw)
	if !filepath.IsAbs(raw) {
		cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
		if err != nil {
			return FileRequest{}, err
		}
		path = filepath.Clean(filepath.Join(cwd, raw))
	}
	developProcFD(pid, path)
	developProcFD(pid, path)
	if resolved, wasProcFD := resolveProcFD(pid, path); wasProcFD {
		path = resolved
	}
	lookup := args.fileLookupRequest(pid, nr, raw, path)
	return FileRequest{
		PID: pid, Syscall: nr, Path: path, Operation: syscallToOperation(nr, args.Flags),
		Flags: args.Flags, Mode: args.Mode, Lookup: &lookup, SessionID: "s",
	}, nil
}

func threadCPU() time.Duration {
	var usage unix.Rusage
	_ = unix.Getrusage(unix.RUSAGE_THREAD, &usage)
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

// cpuRun runs a sub-benchmark and also reports the CPU time its thread used
// per operation. Unlike wall time, CPU time does not count time waiting for
// a busy machine.
func cpuRun(b *testing.B, name string, loop func(b *testing.B)) {
	b.Run(name, func(b *testing.B) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		start := threadCPU()
		loop(b)
		b.ReportMetric(float64(threadCPU()-start)/float64(b.N), "cpu-ns/op")
	})
}

// BenchmarkFileNotificationNixOS compares the handler work for one open on
// develop and on this branch, and breaks the branch's cost down.
func BenchmarkFileNotificationNixOS(b *testing.B) {
	root, err := filepath.EvalSymlinks(b.TempDir())
	require.NoError(b, err)
	paths := nixosTree(b, root)
	loaded, err := policy.LoadFromFile(
		filepath.Join("..", "..", "..", "configs", "policies", "base.yaml"),
	)
	require.NoError(b, err)
	engine, err := policy.NewEngineWithVariables(loaded, true, true, map[string]string{
		"HOME": paths["home"], "PROJECT_ROOT": paths["repo-dir"], "GIT_ROOT": paths["repo-dir"],
	})
	require.NoError(b, err)
	b.Chdir(paths["repo-dir"])
	pid := os.Getpid()
	emitter := &countingEmitter{}
	handler := NewFileHandler(enginePolicy{engine}, nil, emitter, true)
	handle := func(b *testing.B, request FileRequest, err error) {
		if err != nil {
			b.Fatal(err)
		}
		result, _ := handler.Handle(context.Background(), request)
		if result.Action != ActionContinue {
			b.Fatalf("denied: %+v", result)
		}
	}

	for _, name := range []string{
		"sw-bin", "etc-static", "nix-profile", "profile-miss", "store-lib", "store-soname",
		"repo-rel",
	} {
		raw := append([]byte(paths[name]), 0)
		call := SyscallArgs{
			Nr: unix.SYS_OPENAT, Arg0: atFDCWD,
			Arg1: uint64(uintptr(unsafe.Pointer(&raw[0]))), Arg2: unix.O_RDONLY | unix.O_CLOEXEC,
		}
		args := extractFileArgs(call)
		cpuRun(b, name+"/develop", func(b *testing.B) {
			for b.Loop() {
				request, err := developRequest(pid, call.Nr, args)
				handle(b, request, err)
			}
		})
		cpuRun(b, name+"/branch", func(b *testing.B) {
			for b.Loop() {
				request, err := fileNotificationRequest(pid, call.Nr, args, "s")
				handle(b, request, err)
			}
		})
		request, err := fileNotificationRequest(pid, call.Nr, args, "s")
		require.NoError(b, err)
		cpuRun(b, name+"/part-request", func(b *testing.B) {
			for b.Loop() {
				if _, err := fileNotificationRequest(pid, call.Nr, args, "s"); err != nil {
					b.Fatal(err)
				}
			}
		})
		lookup := traceeLookup{PID: pid, Dirfd: unix.AT_FDCWD, Raw: paths[name], FollowFinal: true}
		cpuRun(b, name+"/part-target", func(b *testing.B) {
			for b.Loop() {
				if _, err := resolveTraceePath(lookup); err != nil {
					b.Fatal(err)
				}
			}
		})
		// The component walk, used when the tracee's root or mount namespace
		// differs from the supervisor's.
		cpuRun(b, name+"/part-component-walk", func(b *testing.B) {
			kernelResolveEnabled = false
			defer func() { kernelResolveEnabled = true }()
			for b.Loop() {
				if _, err := resolveTraceePath(lookup); err != nil {
					b.Fatal(err)
				}
			}
		})
		cpuRun(b, name+"/part-prepare", func(b *testing.B) {
			for b.Loop() {
				handler.Prepare(context.Background(), request)
			}
		})
		runtime.KeepAlive(raw)
	}

	// The kernel interfaces the resolution uses, one call each.
	procRoot := "/proc/" + strconv.Itoa(pid) + "/root"
	procCwd := "/proc/" + strconv.Itoa(pid) + "/cwd"
	cpuRun(b, "syscall/statx-proc-root", func(b *testing.B) {
		for b.Loop() {
			if _, err := statxAt(unix.AT_FDCWD, procRoot, 0); err != nil {
				b.Fatal(err)
			}
		}
	})
	cpuRun(b, "syscall/readlink-proc-cwd", func(b *testing.B) {
		for b.Loop() {
			if _, err := os.Readlink(procCwd); err != nil {
				b.Fatal(err)
			}
		}
	})
	cpuRun(b, "syscall/statx-store-lib", func(b *testing.B) {
		for b.Loop() {
			if _, err := statxAt(unix.AT_FDCWD, paths["store-lib"], 0); err != nil {
				b.Fatal(err)
			}
		}
	})
	cpuRun(b, "policy/check-file", func(b *testing.B) {
		for b.Loop() {
			engine.CheckFile(paths["store-lib"], "open")
		}
	})
	b.Logf("events emitted: %d", emitter.events)
}

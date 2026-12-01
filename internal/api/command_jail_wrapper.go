package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/jailfeatures"
)

const (
	// commandJailFeatureProbeTimeout bounds one run of the wrapper probe.
	commandJailFeatureProbeTimeout = 10 * time.Second
	// commandJailFeatureProbeMaxOutput bounds the probe output kept.
	commandJailFeatureProbeMaxOutput = 64 << 10
)

// wrapperIdentity names one wrapper binary. A replaced or rebuilt binary at
// the same path has another identity and is probed again.
type wrapperIdentity struct {
	path  string
	dev   uint64
	ino   uint64
	size  int64
	mtime int64
	ctime int64
}

// wrapperFeatureCache keeps the report of each wrapper identity that
// answered the probe. A failed probe is not kept, so a probe that timed out
// on a busy host is tried again by the next command.
var wrapperFeatureCache = struct {
	sync.Mutex
	reports map[wrapperIdentity]jailfeatures.Report
}{reports: map[wrapperIdentity]jailfeatures.Report{}}

// requireCommandJailWrapper refuses to start a strict jail through a
// wrapper that does not report every command jail feature this supervisor
// uses. A wrapper that does not know a setting ignores it, so an old wrapper
// would run the command with the shared /tmp, /run/user and agentsh state
// the jail hides. It runs before any socket or descriptor is set up.
func requireCommandJailWrapper(wrapperPath string) error {
	report, err := commandJailWrapperFeatures(wrapperPath)
	if err != nil {
		return fmt.Errorf(
			"strict command jail refused: agentsh-unixwrap at %s does not report its "+
				"command jail features, so it is older than this supervisor (%v); install "+
				"the agentsh-unixwrap of the same build or point "+
				"sandbox.unix_sockets.wrapper_bin at it",
			wrapperPath, err)
	}
	missing := jailfeatures.Missing(report, jailfeatures.Supported())
	if len(missing) > 0 {
		return fmt.Errorf(
			"strict command jail refused: agentsh-unixwrap at %s lacks command jail "+
				"features %s; install the agentsh-unixwrap of the same build or point "+
				"sandbox.unix_sockets.wrapper_bin at it",
			wrapperPath, strings.Join(missing, ", "))
	}
	return nil
}

// commandJailWrapperFeatures probes the wrapper once per binary identity.
func commandJailWrapperFeatures(wrapperPath string) (jailfeatures.Report, error) {
	identity, err := wrapperBinaryIdentity(wrapperPath)
	if err != nil {
		return jailfeatures.Report{}, err
	}
	wrapperFeatureCache.Lock()
	defer wrapperFeatureCache.Unlock()
	if report, ok := wrapperFeatureCache.reports[identity]; ok {
		return report, nil
	}
	report, err := probeCommandJailWrapper(identity.path)
	if err != nil {
		return jailfeatures.Report{}, err
	}
	wrapperFeatureCache.reports[identity] = report
	return report, nil
}

func wrapperBinaryIdentity(wrapperPath string) (wrapperIdentity, error) {
	resolved, err := filepath.EvalSymlinks(wrapperPath)
	if err != nil {
		return wrapperIdentity{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return wrapperIdentity{}, err
	}
	if !info.Mode().IsRegular() {
		return wrapperIdentity{}, errors.New("not a regular file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return wrapperIdentity{}, errors.New("file identity unavailable")
	}
	return wrapperIdentity{
		path:  filepath.Clean(resolved),
		dev:   uint64(st.Dev),
		ino:   st.Ino,
		size:  info.Size(),
		mtime: info.ModTime().UnixNano(),
		ctime: st.Ctim.Nano(),
	}, nil
}

// probeCommandJailWrapper runs the wrapper with only the probe flag and an
// empty environment, so it cannot pick up any session configuration.
func probeCommandJailWrapper(path string) (jailfeatures.Report, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandJailFeatureProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, jailfeatures.ProbeFlag)
	cmd.Env = []string{}
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = commandJailFeatureProbeMaxOutput, 4096
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return jailfeatures.Report{}, fmt.Errorf("probe failed: %w: %s", err, detail)
		}
		return jailfeatures.Report{}, fmt.Errorf("probe failed: %w", err)
	}
	return jailfeatures.ParseReport(stdout.Bytes())
}

// limitedBuffer keeps at most limit bytes and drops the rest.
type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.Len(); room > 0 {
		if len(p) > room {
			_, _ = b.Buffer.Write(p[:room])
		} else {
			_, _ = b.Buffer.Write(p)
		}
	}
	return len(p), nil
}

//go:build linux

package goalresource

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestInheritedMonitorChildCannotDowngradeOuterSessionCreatorLock(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	journal, err := Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"session_id":        sessionID,
		"state_path":        filepath.Join(filepath.Dir(ref.RecordPath), "session-state"),
		"provider_kind":     "external",
		"unit_name":         "",
		"supervisor_socket": filepath.Join(os.TempDir(), "relay-test.sock"),
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ValidateResourceForSession("session", payload, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Reserve("session", payload); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	ready := filepath.Join(root, "monitor-ready")
	release := filepath.Join(root, "monitor-release")
	parentRelease := make(chan struct{}, 1)
	monitorExited := make(chan struct{})
	t.Cleanup(func() {
		_ = os.WriteFile(release, []byte("release"), 0o600)
		select {
		case parentRelease <- struct{}{}:
		default:
		}
		_ = journal.Close()
	})
	started := make(chan error, 1)
	finished := make(chan error, 1)
	go func() {
		runErr := journal.RunReserved("session", key, func() error {
			cmd := exec.Command(os.Args[0], "-test.run=^TestGoalResourceCreatorProcessFixture$")
			cmd.ExtraFiles = []*os.File{journal.InheritedLockFile()}
			cmd.Env = append(os.Environ(), "AGENTSH_TEST_GOALRESOURCE_CREATOR_MODE=inherited-lock",
				"AGENTSH_TEST_GOALRESOURCE_CREATOR_MANIFEST="+ref.ManifestPath,
				"AGENTSH_TEST_GOALRESOURCE_CREATOR_LAUNCHER="+ref.LauncherPath,
				"AGENTSH_TEST_GOALRESOURCE_CREATOR_RECORD="+ref.RecordPath,
				"AGENTSH_TEST_GOALRESOURCE_CREATOR_SESSION="+sessionID,
				"AGENTSH_TEST_GOALRESOURCE_CREATOR_READY="+ready,
				"AGENTSH_TEST_GOALRESOURCE_CREATOR_RELEASE="+release)
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			if err := cmd.Start(); err != nil {
				started <- err
				return err
			}
			started <- nil
			if err := cmd.Wait(); err != nil {
				return err
			}
			// Model the parent still publishing its ControlPlaneSnapshot after
			// monitor readiness, before RunReserved can append durable created.
			close(monitorExited)
			<-parentRelease
			return nil
		})
		finished <- runErr
	}()
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	waitCreatorFixtureFile(t, ready)
	type probeResult struct {
		completed bool
		err       error
	}
	probeStarted := make(chan struct{})
	probeFinished := make(chan probeResult, 1)
	go func() {
		close(probeStarted)
		reader, err := OpenReadOnly(ref, sessionID)
		if err != nil {
			probeFinished <- probeResult{err: err}
			return
		}
		_, completed := CreatorCompletion(reader.Record(), "session", key)
		probeFinished <- probeResult{completed: completed, err: reader.Close()}
	}()
	<-probeStarted
	assertProbeWaits := func(window string) {
		t.Helper()
		select {
		case result := <-probeFinished:
			t.Fatalf(
				"blocking probe entered %s before durable parent completion/handoff: %+v",
				window,
				result,
			)
		case <-time.After(100 * time.Millisecond):
		}
	}
	assertProbeWaits("inherited monitor creator")
	if _, err := TryOpenReadOnly(ref, sessionID); !errors.Is(err, ErrJournalBusy) {
		t.Fatalf("probe acquired during inherited child creator: %v", err)
	}
	if err := os.WriteFile(release, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-monitorExited:
	case err := <-finished:
		t.Fatalf("inherited monitor did not reach pending parent window: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("inherited monitor did not finish its readiness fixture")
	}
	if _, completed := CreatorCompletion(journal.Record(), "session", key); completed {
		t.Fatal("parent-pending window already has a created row")
	}
	assertProbeWaits("parent callback pending after monitor readiness")
	parentRelease <- struct{}{}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if _, err := TryOpenReadOnly(ref, sessionID); !errors.Is(err, ErrJournalBusy) {
		t.Fatalf("probe acquired between creator completion and parent downgrade: %v", err)
	}
	if err := journal.DowngradeToShared(); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-probeFinished:
		if result.err != nil || !result.completed {
			t.Fatalf("waiting probe did not observe durable session completion: %+v", result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocking probe did not proceed after parent completion and SH handoff")
	}
	reader, err := TryOpenReadOnly(ref, sessionID)
	if err != nil {
		t.Fatalf("probe refused after parent completed durable session transaction: %v", err)
	}
	_ = reader.Close()
	if _, ok := CreatorCompletion(journal.Record(), "session", key); !ok {
		t.Fatal("outer session creator completion is missing")
	}
}

func TestOpenWithInheritedLockRejectsUnheldSharedAndWrongInodeFDs(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	lockPath := ref.RecordPath + ".lock"
	reject := func(name string, lock *os.File) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestGoalResourceCreatorProcessFixture$")
		cmd.ExtraFiles = []*os.File{lock}
		cmd.Env = append(os.Environ(),
			"AGENTSH_TEST_GOALRESOURCE_CREATOR_MODE=inherited-lock-reject",
			"AGENTSH_TEST_GOALRESOURCE_CREATOR_MANIFEST="+ref.ManifestPath,
			"AGENTSH_TEST_GOALRESOURCE_CREATOR_LAUNCHER="+ref.LauncherPath,
			"AGENTSH_TEST_GOALRESOURCE_CREATOR_RECORD="+ref.RecordPath,
			"AGENTSH_TEST_GOALRESOURCE_CREATOR_SESSION="+sessionID)
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s descriptor was not refused: %v", name, err)
		}
	}

	ordinary, err := os.Open(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	reject("unlocked same-inode", ordinary)
	_ = ordinary.Close()

	wrongPath := filepath.Join(filepath.Dir(ref.RecordPath), "other.lock")
	wrong, err := os.OpenFile(wrongPath, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	reject("wrong-inode", wrong)
	_ = wrong.Close()

	shared, err := OpenReadOnly(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	reject("shared same-inode", shared.InheritedLockFile())
	_ = shared.Close()

	writer, err := Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err = os.Open(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	reject("unlocked descriptor while another OFD holds EX", ordinary)
	_ = ordinary.Close()
	_ = writer.Close()
}

func TestTryOpenReadOnlyRefusesMutation(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	writer, err := Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	helper := creatorTestHelperPayload(t)
	key := resourceKeyForTest(t, "helper", helper, sessionID)
	if err := writer.Reserve("helper", helper); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	marshal := func(value any) json.RawMessage {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	freshPath := filepath.Join(filepath.Dir(ref.RecordPath), "read-only-relay.sock")
	if err := writer.Reserve("session", marshal(map[string]any{
		"session_id":        sessionID,
		"state_path":        filepath.Join(filepath.Dir(ref.RecordPath), "session-state"),
		"provider_kind":     "external",
		"unit_name":         "",
		"supervisor_socket": freshPath,
	})); err != nil {
		t.Fatal(err)
	}
	fresh, err := json.Marshal(map[string]any{
		"socket_path": freshPath,
		"session_id":  sessionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateResourceForSession("relay", fresh, sessionID); err != nil {
		t.Fatalf("fresh valid mutation payload: %v", err)
	}
	// Positive EX-writer controls establish that the seeded session permits
	// fresh relay reservations and creator callbacks; none use freshPath.
	if err := writer.Reserve("relay", marshal(map[string]any{
		"socket_path": filepath.Join(filepath.Dir(ref.RecordPath), "writer-reserve-control.sock"),
		"session_id":  sessionID,
	})); err != nil {
		t.Fatalf("exclusive writer positive Reserve control: %v", err)
	}
	writerCalled := false
	result, err := writer.ReserveAndRun("relay", marshal(map[string]any{
		"socket_path": filepath.Join(filepath.Dir(ref.RecordPath), "writer-run-control.sock"),
		"session_id":  sessionID,
	}), func() CreatorRunResult {
		writerCalled = true
		return CreatorRunResult{ExitStatus: 0, Completed: true}
	})
	if err != nil || !writerCalled || !result.Completed {
		t.Fatalf(
			"exclusive writer positive ReserveAndRun control: result=%+v err=%v effect=%t",
			result,
			err,
			writerCalled,
		)
	}
	record := writer.Record()
	candidate := append(append([]Entry(nil), record.Resources...), Entry{
		Sequence: record.Sequence + 1, Kind: "relay", Key: freshPath, Resource: fresh,
	})
	if err := validateResourceLinks(candidate, record.OwnerUID); err != nil {
		t.Fatalf("fresh mutation must also satisfy complete record linkage: %v", err)
	}
	if _, completed := CreatorCompletion(record, "helper", key); completed {
		t.Fatal("existing helper mutation controls must remain incomplete")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(ref.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := TryOpenReadOnly(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	called := false
	effect := func() error { called = true; return nil }
	attempts := []struct {
		name string
		run  func() error
	}{
		{"reserve fresh valid key", func() error { return reader.Reserve("relay", fresh) }},
		{"reserve and run fresh valid key", func() error {
			_, err := reader.ReserveAndRun("relay", fresh, func() CreatorRunResult {
				called = true
				return CreatorRunResult{ExitStatus: 0, Completed: true}
			})
			return err
		}},
		{
			"run existing incomplete reservation",
			func() error { return reader.RunReserved("helper", key, effect) },
		},
		{
			"run existing allocation effect",
			func() error { return reader.RunAllocationEffect("helper", key, effect) },
		},
		{
			"run existing reservation batch",
			func() error {
				return reader.RunReservedBatch([]ResourceKey{{Kind: "helper", Key: key}}, effect)
			},
		},
	}
	for _, attempt := range attempts {
		if err := attempt.run(); err == nil || called {
			t.Fatalf(
				"nonblocking shared reader allowed %s: err=%v effect=%t",
				attempt.name,
				err,
				called,
			)
		}
		after, err := os.ReadFile(ref.RecordPath)
		if err != nil || string(after) != string(before) {
			t.Fatalf("nonblocking reader mutated record during %s: %v", attempt.name, err)
		}
	}
}

func TestReserveAndRunBlocksProbeUntilCreatorCompletion(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	journal, err := Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	payload := creatorTestHelperPayload(t)
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, runErr := journal.ReserveAndRun("helper", payload, func() CreatorRunResult {
			close(started)
			<-release
			return CreatorRunResult{ExitStatus: 0, Completed: true}
		})
		finished <- runErr
	}()
	<-started
	if _, probeErr := TryOpenReadOnly(ref, sessionID); !errors.Is(probeErr, ErrJournalBusy) {
		t.Fatalf("probe during slow creator error = %v, want in-flight refusal", probeErr)
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReadOnly(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	record, err := Inspect(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := CreatorCompletion(
		record,
		"helper",
		resourceKeyForTest(t, "helper", payload, sessionID),
	); !ok {
		t.Fatal("durable helper completion entry is missing")
	}
}

func TestCreatorCrashAndReplayLeaveReservationUncompleted(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	payload := creatorTestHelperPayload(t)
	key := resourceKeyForTest(t, "helper", payload, sessionID)
	journal, err := Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = journal.ReserveAndRun("helper", payload, func() CreatorRunResult {
		return CreatorRunResult{ExitStatus: -1, Completed: false, Err: errors.New("creator killed")}
	})
	if !errors.Is(err, ErrCreatorIncomplete) {
		t.Fatalf("incomplete creator error = %v", err)
	}
	called := false
	_, err = journal.ReserveAndRun(
		"helper",
		payload,
		func() CreatorRunResult {
			called = true
			return CreatorRunResult{ExitStatus: 0, Completed: true}
		},
	)
	if !errors.Is(err, ErrReservationReplay) || called {
		t.Fatalf("replay error=%v creator_called=%t", err, called)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	record, err := Inspect(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := CreatorCompletion(record, "helper", key); ok {
		t.Fatal("killed creator received a completion record")
	}
}

func TestReserveAndRunUsesRealChildAndRefusesReplayBeforeExec(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	payload := creatorTestHelperPayload(t)
	journal, err := Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	root := t.TempDir()
	ready := filepath.Join(root, "creator-ready")
	release := filepath.Join(root, "creator-release")
	finished := filepath.Join(root, "creator-finished")
	t.Cleanup(func() { _ = os.WriteFile(release, []byte("release"), 0o600) })
	resultCh := make(chan error, 1)
	go func() {
		_, runErr := journal.ReserveAndRun("helper", payload, func() CreatorRunResult {
			cmd := creatorFixtureCommand("block", ready, release, "", "")
			err := cmd.Run()
			if err == nil {
				return CreatorRunResult{ExitStatus: 0, Completed: true}
			}
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() >= 0 {
				return CreatorRunResult{ExitStatus: exitErr.ExitCode(), Completed: true, Err: err}
			}
			return CreatorRunResult{ExitStatus: -1, Completed: false, Err: err}
		})
		resultCh <- runErr
	}()
	waitCreatorFixtureFile(t, ready)
	if _, probeErr := TryOpenReadOnly(ref, sessionID); !errors.Is(probeErr, ErrJournalBusy) {
		t.Fatalf("real creator concurrent probe error=%v, want journal busy", probeErr)
	}
	if err := os.WriteFile(release, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-resultCh; err != nil {
		t.Fatal(err)
	}
	// An actual child command that would leave a marker must not run on replay.
	marker := filepath.Join(root, "replay-executed")
	_, err = journal.ReserveAndRun("helper", payload, func() CreatorRunResult {
		cmd := creatorFixtureCommand("marker", marker, "", "", "")
		runErr := cmd.Run()
		return CreatorRunResult{ExitStatus: 0, Completed: runErr == nil, Err: runErr}
	})
	if !errors.Is(err, ErrReservationReplay) {
		t.Fatalf("real replay error=%v, want refusal", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("replayed creator executed before refusal: %v", err)
	}
	_ = finished
}

func TestReserveAndRunNonzeroParentLeavesRealDescendantPending(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	payload := creatorTestHelperPayload(t)
	journal, err := Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	root := t.TempDir()
	ready := filepath.Join(root, "descendant-ready")
	release := filepath.Join(root, "descendant-release")
	finished := filepath.Join(root, "descendant-finished")
	pidPath := filepath.Join(root, "descendant-pid")
	t.Cleanup(func() { _ = os.WriteFile(release, []byte("release"), 0o600) })
	result, err := journal.ReserveAndRun("helper", payload, func() CreatorRunResult {
		cmd := creatorFixtureCommand("spawn", ready, release, finished, pidPath)
		runErr := cmd.Run()
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) && exitErr.ExitCode() >= 0 {
			return CreatorRunResult{ExitStatus: exitErr.ExitCode(), Completed: true, Err: runErr}
		}
		return CreatorRunResult{ExitStatus: -1, Completed: false, Err: runErr}
	})
	if err != nil || result.ExitStatus != 23 {
		t.Fatalf("nonzero creator result=%+v err=%v", result, err)
	}
	pidData, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(pidData))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid))); err != nil {
		t.Fatalf("descendant exited before quiescence check: %v", err)
	}
	key := resourceKeyForTest(t, "helper", payload, sessionID)
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	record, err := Inspect(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	completion, ok := CreatorCompletion(record, "helper", key)
	if !ok {
		t.Fatal("normal nonzero creator completion was not recorded")
	}
	var value struct {
		ExitStatus int `json:"exit_status"`
	}
	if err := json.Unmarshal(completion.Resource, &value); err != nil || value.ExitStatus != 23 {
		t.Fatalf("completion=%s err=%v", completion.Resource, err)
	}
	if err := os.WriteFile(release, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitCreatorFixtureFile(t, finished)
}

func TestReserveAndRunKilledSupervisorLeavesRealDescendantPending(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	payload := creatorTestHelperPayload(t)
	root := t.TempDir()
	ready := filepath.Join(root, "descendant-ready")
	release := filepath.Join(root, "descendant-release")
	finished := filepath.Join(root, "descendant-finished")
	pidPath := filepath.Join(root, "descendant-pid")
	t.Cleanup(func() { _ = os.WriteFile(release, []byte("release"), 0o600) })
	cmd := exec.Command(os.Args[0], "-test.run=^TestGoalResourceCreatorProcessFixture$")
	cmd.Env = append(
		os.Environ(),
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_MODE=supervisor",
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_RECORD="+ref.RecordPath,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_MANIFEST="+ref.ManifestPath,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_LAUNCHER="+ref.LauncherPath,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_SESSION="+sessionID,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_RESOURCE="+string(
			payload,
		),
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_READY="+ready,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_RELEASE="+release,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_FINISHED="+finished,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_PID="+pidPath,
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitCreatorFixtureFile(t, ready)
	pidData, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	descendantPID, err := strconv.Atoi(string(pidData))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(descendantPID))); err != nil {
		t.Fatalf("descendant exited before supervisor kill: %v", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("killed allocation supervisor exited normally")
	}
	record, err := Inspect(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	key := resourceKeyForTest(t, "helper", payload, sessionID)
	if _, ok := CreatorCompletion(record, "helper", key); ok {
		t.Fatal("killed allocation supervisor wrote a creator completion")
	}
	reserved := false
	for _, entry := range record.Resources {
		if entry.Kind == "helper" && entry.Key == key {
			reserved = true
		}
	}
	if !reserved {
		t.Fatal("reservation was not durable before supervisor was killed")
	}
	if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(descendantPID))); err != nil {
		t.Fatalf("creator descendant did not remain pending after supervisor kill: %v", err)
	}
	if err := os.WriteFile(release, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitCreatorFixtureFile(t, finished)
}

func TestCreatorDescendantReadinessPublishesPID(t *testing.T) {
	root := t.TempDir()
	ready := filepath.Join(root, "ready")
	release := filepath.Join(root, "release")
	pidPath := filepath.Join(root, "pid")
	cmd := creatorFixtureCommand("descendant", ready, release, "", pidPath)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(release, []byte("release"), 0o600); err != nil {
			t.Error(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	waitCreatorFixtureFile(t, ready)
	pidData, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("ready descendant has not published its PID: %v", err)
	}
	if got, want := string(pidData), strconv.Itoa(cmd.Process.Pid); got != want {
		t.Fatalf("ready descendant PID = %q, want %q", got, want)
	}
}

func TestGoalResourceCreatorProcessFixture(t *testing.T) {
	mode := os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_MODE")
	if mode == "" {
		return
	}
	ready := os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_READY")
	release := os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_RELEASE")
	finished := os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_FINISHED")
	pidPath := os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_PID")
	switch mode {
	case "inherited-lock", "inherited-lock-reject":
		ref := Reference{
			ManifestPath: os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_MANIFEST"),
			LauncherPath: os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_LAUNCHER"),
			RecordPath:   os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_RECORD"),
		}
		ref, err := ReadReference(ref.ManifestPath, ref.LauncherPath, ref.RecordPath)
		if err != nil {
			os.Exit(27)
		}
		sessionID := os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_SESSION")
		lock := os.NewFile(uintptr(3), "goal-resource-owner.lock")
		journal, err := OpenWithInheritedLock(ref, sessionID, lock)
		if mode == "inherited-lock-reject" {
			if err == nil {
				_ = journal.Close()
				os.Exit(29)
			}
			return
		}
		if err != nil {
			os.Exit(28)
		}
		if ready != "" {
			_ = os.WriteFile(ready, []byte("ready"), 0o600)
		}
		waitCreatorFixtureRelease(release)
		_ = journal.Close()
	case "descendant":
		// Readiness must include PID publication, even if this process runs
		// before its parent's cmd.Start returns.
		if pidPath != "" {
			if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		fallthrough
	case "block":
		if ready != "" {
			_ = os.WriteFile(ready, []byte("ready"), 0o600)
		}
		waitCreatorFixtureRelease(release)
		if finished != "" {
			_ = os.WriteFile(finished, []byte("finished"), 0o600)
		}
	case "spawn":
		cmd := creatorFixtureCommand("descendant", ready, release, finished, pidPath)
		if err := cmd.Start(); err != nil {
			os.Exit(24)
		}
		waitCreatorFixtureFileRaw(ready)
		os.Exit(23)
	case "spawn-wait":
		cmd := creatorFixtureCommand("descendant", ready, release, finished, pidPath)
		if err := cmd.Start(); err != nil {
			os.Exit(24)
		}
		waitCreatorFixtureFileRaw(ready)
		waitCreatorFixtureRelease(release)
		if err := cmd.Wait(); err != nil {
			os.Exit(26)
		}
	case "supervisor":
		ref := Reference{ManifestPath: os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_MANIFEST"),
			LauncherPath: os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_LAUNCHER"),
			RecordPath:   os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_RECORD")}
		ref, err := ReadReference(ref.ManifestPath, ref.LauncherPath, ref.RecordPath)
		if err != nil {
			os.Exit(27)
		}
		sessionID := os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_SESSION")
		journal, err := Open(ref, sessionID)
		if err != nil {
			os.Exit(28)
		}
		payload := json.RawMessage(os.Getenv("AGENTSH_TEST_GOALRESOURCE_CREATOR_RESOURCE"))
		_, _ = journal.ReserveAndRun("helper", payload, func() CreatorRunResult {
			cmd := creatorFixtureCommand("spawn-wait", ready, release, finished, pidPath)
			runErr := cmd.Run()
			if runErr == nil {
				return CreatorRunResult{ExitStatus: 0, Completed: true}
			}
			var exitErr *exec.ExitError
			if errors.As(runErr, &exitErr) && exitErr.ExitCode() >= 0 {
				return CreatorRunResult{
					ExitStatus: exitErr.ExitCode(),
					Completed:  true,
					Err:        runErr,
				}
			}
			return CreatorRunResult{ExitStatus: -1, Completed: false, Err: runErr}
		})
		_ = journal.Close()
	case "marker":
		if ready != "" {
			_ = os.WriteFile(ready, []byte("ran"), 0o600)
		}
	}
}

func creatorFixtureCommand(mode, ready, release, finished, pid string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestGoalResourceCreatorProcessFixture$")
	cmd.Env = append(
		os.Environ(),
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_MODE="+mode,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_READY="+ready,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_RELEASE="+release,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_FINISHED="+finished,
		"AGENTSH_TEST_GOALRESOURCE_CREATOR_PID="+pid,
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd
}

func waitCreatorFixtureFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for real creator fixture file %s", path)
}
func waitCreatorFixtureFileRaw(path string) {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	os.Exit(25)
}
func waitCreatorFixtureRelease(path string) {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestReserveAndRunRecordsNormalNonzeroExit(t *testing.T) {
	ref, sessionID := newCreatorTestRecord(t)
	payload := creatorTestHelperPayload(t)
	key := resourceKeyForTest(t, "helper", payload, sessionID)
	journal, err := Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	result, err := journal.ReserveAndRun("helper", payload, func() CreatorRunResult {
		return CreatorRunResult{
			ExitStatus: 23,
			Completed:  true,
			Err:        fmt.Errorf("creator returned 23"),
		}
	})
	if err != nil || result.ExitStatus != 23 {
		t.Fatalf("creator result=%+v err=%v", result, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	record, err := Inspect(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := CreatorCompletion(record, "helper", key)
	if !ok {
		t.Fatal("normal nonzero creator completion is missing")
	}
	var completion struct {
		ExitStatus int `json:"exit_status"`
	}
	if err := json.Unmarshal(
		entry.Resource,
		&completion,
	); err != nil ||
		completion.ExitStatus != 23 {
		t.Fatalf("completion=%s err=%v", entry.Resource, err)
	}
}

func newCreatorTestRecord(t *testing.T) (Reference, string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("helper allocator contract test needs a non-root owner UID")
	}
	root := t.TempDir()
	worker := filepath.Join(root, "worker")
	if err := os.Mkdir(worker, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.yaml")
	configData := []byte("sessions: {}\n")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	piState := filepath.Join(root, "pi-state")
	sessions := filepath.Join(root, "sessions")
	workspaces := filepath.Join(root, "workspaces")
	for _, path := range []string{piState, sessions, workspaces} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	session := "session-11111111-1111-4111-8111-111111111111"
	manifestPath := filepath.Join(worker, ManifestName)
	launcherPath := filepath.Join(worker, LauncherName)
	recordPath := filepath.Join(worker, RecordName)
	manifest := map[string]any{
		"binding": map[string]any{
			"entryId": "entry-1",
			"identity": map[string]any{
				"sessionId":   "parent",
				"runtimeId":   "run",
				"taskId":      "task",
				"childId":     "child",
				"jobId":       "job",
				"attempt":     1,
				"workerEpoch": "epoch",
			},
		},
		"repos":           []any{map[string]any{"name": "repo"}},
		"resume_draft_id": "",
	}
	launcher := map[string]any{
		"piAutoGoal": map[string]any{
			"resourceRecordVersion": SchemaVersion,
			"resourceRecordPath":    recordPath,
			"stateDirectory":        piState,
			"originBindings":        []any{},
			"repositoryBindings":    []any{},
		},
	}
	writeJSONFile(t, manifestPath, manifest)
	writeJSONFile(t, launcherPath, launcher)
	ref, err := Init(
		InitOptions{
			ManifestPath: manifestPath,
			LauncherPath: launcherPath,
			RecordPath:   recordPath,
			SessionID:    session,
			Roots: Roots{
				PiAutoState:     piState,
				Config:          configPath,
				ConfigSHA256:    digest(configData),
				AgentSessions:   sessions,
				AgentWorkspaces: workspaces,
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return ref, session
}

func creatorTestHelperPayload(t *testing.T) json.RawMessage {
	t.Helper()
	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	lease := "lease-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	root := filepath.Join("/run/agentsh/nethelper", fmt.Sprint(uid), lease)
	payload, err := json.Marshal(
		map[string]any{
			"lease_id": lease,
			"unit_name": fmt.Sprintf(
				"agentsh-nethelper-ephemeral-%d-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa.service",
				uid,
			),
			"lease_dir":         root,
			"socket_path":       filepath.Join(root, "nethelper.sock"),
			"credential_path":   filepath.Join(root, "instance-credential"),
			"helper_executable": "/nix/store/test/bin/agentsh",
			"target_uid":        uid,
			"target_gid":        gid,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func resourceKeyForTest(t *testing.T, kind string, payload json.RawMessage, session string) string {
	t.Helper()
	key, _, err := validateResource(kind, payload, session)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

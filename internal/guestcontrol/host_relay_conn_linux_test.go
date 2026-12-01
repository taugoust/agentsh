//go:build linux

package guestcontrol

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

type hostNoDeadlineStream struct{ bytes.Buffer }

func (*hostNoDeadlineStream) Close() error { return nil }

func TestHostRelaySupervisorConnRequiresActualDeadlineSupport(t *testing.T) {
	if conn, err := hostSupervisorNetConn(&hostNoDeadlineStream{}); err == nil || conn != nil {
		t.Fatal("stream without deadline support was accepted")
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	conn, err := hostSupervisorNetConn(left)
	if err != nil {
		t.Fatal(err)
	}
	if conn != left || conn.LocalAddr() != left.LocalAddr() ||
		conn.RemoteAddr() != left.RemoteAddr() {
		t.Fatal("connection identity changed")
	}
	if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = conn.Read(make([]byte, 1))
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("read deadline was not enforced: %v", err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = conn.Write([]byte("blocked"))
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("write deadline was not enforced: %v", err)
	}
}

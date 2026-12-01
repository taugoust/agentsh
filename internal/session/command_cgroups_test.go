package session

import "testing"

func TestCommandCgroupRegistration(t *testing.T) {
	s := &Session{}
	if s.HasCommandCgroups() || s.OwnsCommandCgroup(7) {
		t.Fatal("new session owns a command cgroup")
	}
	first := s.RegisterCommandCgroup(7)
	second := s.RegisterCommandCgroup(7)
	if !s.HasCommandCgroups() || !s.OwnsCommandCgroup(7) || s.OwnsCommandCgroup(8) {
		t.Fatal("registered cgroup not reported")
	}
	first()
	first()
	if !s.OwnsCommandCgroup(7) {
		t.Fatal("a repeated unregister dropped another registration")
	}
	second()
	if s.HasCommandCgroups() || s.OwnsCommandCgroup(7) {
		t.Fatal("cgroup still owned after every registration was removed")
	}

	s.RegisterCommandCgroup(0)()
	if s.HasCommandCgroups() || s.OwnsCommandCgroup(0) {
		t.Fatal("cgroup ID 0 registered")
	}
	var nilSession *Session
	nilSession.RegisterCommandCgroup(7)()
	if nilSession.HasCommandCgroups() || nilSession.OwnsCommandCgroup(7) {
		t.Fatal("nil session owns a command cgroup")
	}
}

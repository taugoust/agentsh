package jailfeatures

import (
	"reflect"
	"testing"
)

func TestParseReportAndMissing(t *testing.T) {
	report, err := ParseReport([]byte(`{"command_jail_features":["hide_directory_trees"]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := Missing(report, []string{PrivateDirectories, HideDirectoryTrees})
	if !reflect.DeepEqual(got, []string{PrivateDirectories}) {
		t.Fatalf("missing = %v", got)
	}
	for _, bad := range []string{"", "usage: agentsh-unixwrap -- <command>", `{}`, `{"x":1}`} {
		if _, err := ParseReport([]byte(bad)); err == nil {
			t.Fatalf("report %q was accepted", bad)
		}
	}
	empty, err := ParseReport([]byte(`{"command_jail_features":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := Missing(empty, Supported()); len(got) != len(Supported()) {
		t.Fatalf("an empty report misses %v", got)
	}
}

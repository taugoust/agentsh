//go:build linux && cgo

package main

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/agentsh/agentsh/internal/jailfeatures"
)

func TestHandleJailFeatureProbeReportsThisBuild(t *testing.T) {
	var out bytes.Buffer
	probed, err := handleJailFeatureProbe(
		[]string{"agentsh-unixwrap", jailfeatures.ProbeFlag}, &out)
	if !probed || err != nil {
		t.Fatalf("probe handled=%t err=%v", probed, err)
	}
	report, err := jailfeatures.ParseReport(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(report.Features, jailfeatures.Supported()) {
		t.Fatalf("reported %v, want %v", report.Features, jailfeatures.Supported())
	}
	if missing := jailfeatures.Missing(report, jailfeatures.Supported()); len(missing) != 0 {
		t.Fatalf("this build misses its own features %v", missing)
	}

	for _, args := range [][]string{
		{"agentsh-unixwrap", "--", "true"},
		{"agentsh-unixwrap", jailfeatures.ProbeFlag, "extra"},
		{"agentsh-unixwrap"},
	} {
		out.Reset()
		if probed, _ := handleJailFeatureProbe(args, &out); probed || out.Len() != 0 {
			t.Fatalf("args %q were taken for the probe", args)
		}
	}
}

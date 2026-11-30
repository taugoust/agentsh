package config

import (
	"strings"
	"testing"
)

func TestBackgroundExec_DefaultConcurrency(t *testing.T) {
	cfg, err := loadFromString(t, "sessions: {}\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Sessions.BackgroundExec.MaxConcurrency; got != DefaultBackgroundExecConcurrency {
		t.Fatalf("sessions.background_exec.max_concurrency = %d, want %d",
			got, DefaultBackgroundExecConcurrency)
	}
	if got := cfg.Sessions.BackgroundExec.Concurrency(); got != 4 {
		t.Fatalf("background exec concurrency = %d, want 4", got)
	}
	if got := cfg.Sessions.Subagents.ExecConcurrency(); got != 1 {
		t.Fatalf("background default changed child exec concurrency to %d", got)
	}
}

func TestBackgroundExec_ParsesAndValidatesConcurrency(t *testing.T) {
	cfg, err := loadFromString(t, "sessions:\n  background_exec:\n    max_concurrency: 2\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Sessions.BackgroundExec.Concurrency(); got != 2 {
		t.Fatalf("background exec concurrency = %d, want 2", got)
	}

	for _, value := range []string{"-1", "17"} {
		t.Run(value, func(t *testing.T) {
			_, err := loadFromString(
				t,
				"sessions:\n  background_exec:\n    max_concurrency: "+value+"\n",
			)
			if err == nil ||
				!strings.Contains(
					err.Error(),
					"sessions.background_exec.max_concurrency must be between 1 and 16",
				) {
				t.Fatalf("Load error = %v", err)
			}
		})
	}
}

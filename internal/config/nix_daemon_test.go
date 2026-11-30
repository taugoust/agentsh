package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNixDaemonDefaultsOff(t *testing.T) {
	cfg := &Config{}
	applyDefaults(cfg)
	if cfg.Sandbox.NixDaemon.Enabled {
		t.Fatal("sandbox.nix_daemon.enabled must default to false")
	}
	if cfg.Sandbox.NixDaemon.SocketDir != DefaultNixDaemonSocketDir {
		t.Fatalf("socket_dir = %q", cfg.Sandbox.NixDaemon.SocketDir)
	}
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
}

func TestNixDaemonUnmarshal(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte(
		"sandbox:\n  nix_daemon:\n    enabled: true\n    socket_dir: /nix/var/nix/sessions\n",
	), &cfg); err != nil {
		t.Fatal(err)
	}
	applyDefaults(&cfg)
	if !cfg.Sandbox.NixDaemon.Enabled ||
		cfg.Sandbox.NixDaemon.SocketDir != "/nix/var/nix/sessions" {
		t.Fatalf("nix_daemon = %+v", cfg.Sandbox.NixDaemon)
	}
}

func TestNixDaemonRejectsUnsafeSocketDir(t *testing.T) {
	for _, dir := range []string{"relative/dir", "/nix/var/../tmp", "/"} {
		cfg := &Config{}
		applyDefaults(cfg)
		cfg.Sandbox.NixDaemon.Enabled = true
		cfg.Sandbox.NixDaemon.SocketDir = dir
		err := validateConfig(cfg)
		if err == nil || !strings.Contains(err.Error(), "sandbox.nix_daemon.socket_dir") {
			t.Fatalf("socket_dir %q: err = %v", dir, err)
		}
	}
}

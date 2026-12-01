// Package nixdaemonsocket holds the per-session Nix daemon socket defaults.
// It has no dependencies so that config and nethelper can share them without
// config pulling in nethelper and its embedded eBPF objects.
package nixdaemonsocket

// DefaultDir is the root-owned directory below which the helper places
// per-session Nix daemon sockets. It lives under /nix/var/nix because session
// jails may hide /run while still exposing the Nix state directory.
const DefaultDir = "/nix/var/nix/agentsh"

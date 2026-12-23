// Package leasepaths derives the fixed paths of an ephemeral nethelper lease.
// It has no kernel or eBPF dependencies, so tests and tools can use it cheaply.
package leasepaths

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

const (
	// RuntimeBase holds one root-owned runtime directory per UID.
	RuntimeBase = "/run/agentsh/nethelper"
	// PinBase holds the pinned eBPF objects of each lease.
	PinBase = "/sys/fs/bpf/agentsh/nethelper-ephemeral"
)

// Paths are fixed helper-selected locations for one transient SSH bootstrap.
// Callers may select only the lease ID and target UID.
type Paths struct {
	LeaseID                string `json:"lease_id"`
	UnitName               string `json:"unit_name"`
	RuntimeDir             string `json:"runtime_dir"`
	SocketPath             string `json:"socket_path"`
	CredentialFile         string `json:"credential_file"`
	RootCredential         string `json:"-"`
	ResultFile             string `json:"result_file"`
	CompositionScratchRoot string `json:"composition_scratch_root"`
	PinLeaseDir            string `json:"-"`
	PinRoot                string `json:"pin_root"`
}

// ValidateLeaseID accepts only lease-<canonical non-zero UUID>.
func ValidateLeaseID(leaseID string) error {
	leaseID = strings.TrimSpace(leaseID)
	if !strings.HasPrefix(leaseID, "lease-") {
		return fmt.Errorf("ephemeral lease id must start with lease-")
	}
	parsed, err := uuid.Parse(strings.TrimPrefix(leaseID, "lease-"))
	if err != nil || parsed == uuid.Nil {
		return fmt.Errorf("ephemeral lease id must contain a non-zero UUID")
	}
	if "lease-"+parsed.String() != leaseID {
		return fmt.Errorf("ephemeral lease id must use canonical lowercase UUID form")
	}
	return nil
}

// ForUID returns the paths of lease leaseID for uid.
func ForUID(uid uint32, leaseID string) (Paths, error) {
	if err := ValidateLeaseID(leaseID); err != nil {
		return Paths{}, err
	}
	uidText := strconv.FormatUint(uint64(uid), 10)
	leaseDir := filepath.Join(RuntimeBase, uidText, leaseID)
	pinLeaseDir := filepath.Join(PinBase, uidText, leaseID)
	leaseSuffix := strings.TrimPrefix(leaseID, "lease-")
	return Paths{
		LeaseID: leaseID,
		UnitName: "agentsh-nethelper-ephemeral-" + uidText + "-" + leaseSuffix +
			".service",
		RuntimeDir:             leaseDir,
		SocketPath:             filepath.Join(leaseDir, "nethelper.sock"),
		CredentialFile:         filepath.Join(leaseDir, "instance-credential"),
		RootCredential:         filepath.Join(leaseDir, "root-credential"),
		ResultFile:             filepath.Join(leaseDir, "bootstrap.json"),
		CompositionScratchRoot: filepath.Join(leaseDir, "composition"),
		PinLeaseDir:            pinLeaseDir,
		PinRoot:                filepath.Join(pinLeaseDir, "pins"),
	}, nil
}

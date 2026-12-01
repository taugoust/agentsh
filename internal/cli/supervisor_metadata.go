package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/agentsh/agentsh/internal/client"
	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/detached"
)

const supervisorProtocolVersion = detached.ProtocolVersion

type supervisorMetadata = detached.Metadata

type supervisorDiscoveryOptions = detached.DiscoveryOptions

func writeSupervisorMetadata(stateDir string, meta supervisorMetadata) error {
	return detached.WriteMetadata(stateDir, meta)
}

func readSupervisorMetadata(sessionID string) (supervisorMetadata, string, error) {
	if err := validateDetachedSessionID(sessionID); err != nil {
		return supervisorMetadata{}, "", err
	}
	return readSupervisorMetadataFromRoot(detachedSessionsRoot(), sessionID)
}

func readSupervisorMetadataFromRoot(
	root string,
	sessionID string,
) (supervisorMetadata, string, error) {
	return detached.ReadMetadataFromRoot(root, sessionID)
}

func listSupervisorMetadata() ([]supervisorMetadata, error) {
	metas, err := listSupervisorMetadataFromRoot(detachedSessionsRoot(), supervisorDiscoveryOptions{
		RequireSocket: true,
		CheckPID:      true,
		PIDAlive:      supervisorPIDAlive,
	})
	if err != nil {
		return nil, err
	}
	// Discovery callers need routing metadata, never the detached bridge
	// credential. Keep it confined to the mode-0600 on-disk record. Protocol-v2
	// records are returned only after their protected metadata matches the live
	// socket incarnation handshake.
	out := make([]supervisorMetadata, 0, len(metas))
	for _, meta := range metas {
		if err := validateSupervisorMetadataUsable(meta); err != nil {
			continue
		}
		if meta.ProtocolVersion >= 2 {
			c := client.NewWithTimeout("unix://"+meta.SupervisorSock, "", 2*time.Second)
			c, authErr := authenticateDetachedRelayClient(c, meta)
			if authErr != nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err := validateDetachedRuntimeHandshake(ctx, c, meta)
			cancel()
			if err != nil {
				continue
			}
		}
		meta.EventToken = ""
		meta.NetworkEnforcement = detached.StaleNetworkEnforcementSnapshot(meta.NetworkEnforcement)
		out = append(out, meta)
	}
	return out, nil
}

func listSupervisorMetadataFromRoot(
	root string,
	opts supervisorDiscoveryOptions,
) ([]supervisorMetadata, error) {
	if opts.CheckPID && opts.PIDAlive == nil {
		opts.PIDAlive = supervisorPIDAlive
	}
	return detached.ListMetadataFromRoot(root, opts)
}

func validateSupervisorMetadataUsable(meta supervisorMetadata) error {
	return detached.ValidateUsable(meta, supervisorPIDAlive)
}

// Child helper CLIs use only their inherited cap, never protected metadata's
// frontend token. Legacy metadata without a credential keeps read compatibility.
func authenticateDetachedRelayClient(
	c *client.Client, meta supervisorMetadata,
) (*client.Client, error) {
	frontend, child := meta.EventToken, os.Getenv("AGENTSH_CHILD_CAPABILITY")
	if child != "" {
		if os.Getenv("AGENTSH_DETACHED_CONTROL_TOKEN") != "" {
			return nil, fmt.Errorf("child helper has frontend credentials")
		}
		frontend = ""
	}
	if frontend == "" && child == "" {
		return c, nil
	}
	return c.WithUnixRelayCredentials(frontend, child)
}

func detachedSessionsRoot() string {
	return filepath.Join(config.GetUserStateDir(), "sessions")
}

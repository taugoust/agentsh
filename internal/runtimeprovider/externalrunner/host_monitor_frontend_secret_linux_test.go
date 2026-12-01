//go:build linux

package externalrunner

import (
	"strings"
	"testing"
)

func TestHostMonitorSecretRejectsGuestFrontendAuthorityReuse(t *testing.T) {
	request := HostMonitorRequest{
		MonitorID: strings.Repeat("3", 64), SessionID: "session-fixture",
		ExpectedGuestGeneration: 1,
	}
	first, err := newProviderSecret()
	if err != nil {
		t.Fatal(err)
	}
	second, err := newProviderSecret()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("runtime incarnations reused host frontend credential")
	}
	secret := HostMonitorGuestSecret{
		SchemaVersion: HostMonitorSchemaVersionV1, MonitorID: request.MonitorID,
		SessionID: request.SessionID, Generation: 1,
		IncarnationID: "11111111-2222-4333-8444-555555555555",
		EventToken:    first, GuestEventToken: strings.Repeat("7", 64),
	}
	if err := secret.Validate(request); err != nil {
		t.Fatal(err)
	}
	secret.EventToken = secret.GuestEventToken
	if secret.Validate(request) == nil {
		t.Fatal("guest authority accepted as host frontend secret")
	}
	secret.EventToken, secret.GuestEventToken = first, ""
	if secret.Validate(request) == nil {
		t.Fatal("legacy guest-only secret accepted without separation")
	}
}

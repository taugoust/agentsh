package runtimeprovider

import (
	"context"
	"errors"
	"testing"
)

type unknownRefusalProvider struct{ *fakeProvider }

func (p *unknownRefusalProvider) Recover(context.Context, Manifest) (Instance, error) {
	return nil, p.recoverErr
}

func TestControllerRecoveryRefusalRetainsValidatedOwnershipWithoutCleanup(t *testing.T) {
	for _, failure := range []string{
		"known", "unknown", "session", "provider", "profile", "endpoint",
		"regression", "incarnation",
	} {
		t.Run(failure, func(t *testing.T) {
			ctx := context.Background()
			request, provider, instance := readyFixture(t)
			controller := Controller{}
			if _, err := controller.Start(ctx, provider, request); err != nil {
				t.Fatal(err)
			}
			prior, err := ReadManifest(request.StateDir)
			if err != nil {
				t.Fatal(err)
			}
			identity, endpoint := instance.identity, instance.endpoint
			instance.identity.Generation++
			instance.identity.IncarnationID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
			switch failure {
			case "session":
				instance.identity.SessionID = "session-22222222-2222-4222-8222-222222222222"
			case "provider":
				instance.identity.Provider = "other"
			case "profile":
				instance.identity.Profile = "other"
			case "endpoint":
				instance.endpoint.Address = "relative"
			case "regression":
				instance.identity.Generation = 0
			case "incarnation":
				instance.identity.IncarnationID = identity.IncarnationID
			}
			provider.openErr = errors.New("force recovery")
			provider.recoverErr = &RecoveryRefusedError{Cause: errors.New("admission refused")}
			var recovering Provider = provider
			if failure == "unknown" {
				recovering = &unknownRefusalProvider{provider}
			}
			if _, err := controller.Recover(ctx, recovering, request.StateDir, prior); err == nil {
				t.Fatal("refusal was accepted")
			}
			retained, err := ReadManifest(request.StateDir)
			if err != nil {
				t.Fatal(err)
			}
			if retained.State != StateRecovering || retained.CleanupComplete ||
				retained.CleanupPending ||
				!retained.CleanupIntentKnown ||
				retained.LastError == "" {
				t.Fatalf("refusal invented cleanup or blocked retry: %+v", retained)
			}
			if failure == "known" {
				if retained.Identity != instance.identity {
					t.Fatal("known current owner not retained")
				}
			} else if retained.Identity != identity || retained.Endpoint != endpoint {
				t.Fatal("untrusted or unknown owner replaced prior identity")
			}
			if instance.stops != 0 || instance.destroys != 0 {
				t.Fatal("refusal automatically destroyed ownership")
			}
			provider.openErr = nil
			provider.instance = instance
			if failure != "known" {
				instance.identity, instance.endpoint = identity, endpoint
			}
			if err := controller.Stop(
				ctx,
				provider,
				request.StateDir,
				retained,
				StopReasonRecoveryFailed,
			); err != nil {
				t.Fatal(err)
			}
			if instance.stops != 1 || instance.destroys != 1 {
				t.Fatal("explicit Stop skipped exact cleanup")
			}
		})
	}
}

func TestControllerRecoveryRefusalRetryCommitsReadyIdentity(t *testing.T) {
	ctx := context.Background()
	request, provider, instance := readyFixture(t)
	controller := Controller{}
	if _, err := controller.Start(ctx, provider, request); err != nil {
		t.Fatal(err)
	}
	prior, err := ReadManifest(request.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	instance.identity.Generation++
	instance.identity.IncarnationID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	provider.openErr = errors.New("stale outer identity")
	provider.recoverErr = &RecoveryRefusedError{Cause: errors.New("intent retirement interrupted")}
	if _, err := controller.Recover(ctx, provider, request.StateDir, prior); err == nil {
		t.Fatal("interrupted retirement accepted")
	}
	retained, err := ReadManifest(request.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	provider.openErr, provider.recoverErr = nil, nil
	instance.status.Identity, instance.status.Endpoint = instance.identity, instance.endpoint
	if _, err := controller.Recover(ctx, provider, request.StateDir, retained); err != nil {
		t.Fatal(err)
	}
	committed, err := ReadManifest(request.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if committed.State != StateReady || committed.Identity != instance.identity ||
		committed.CleanupComplete ||
		committed.CleanupPending {
		t.Fatalf("retry did not persist readiness: %+v", committed)
	}
	if provider.recovers != 2 || instance.stops != 0 || instance.destroys != 0 {
		t.Fatal("retry skipped outer commit or destroyed retained owner")
	}
}

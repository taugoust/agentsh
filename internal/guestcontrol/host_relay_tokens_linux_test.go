//go:build linux

package guestcontrol

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/detachedtransport"
)

func TestHostRelayGuestTokenCannotAuthenticateFrontend(t *testing.T) {
	f := newHostSubagentFixture(t)
	for _, path := range []string{"/health", hostFixtureSpawn} {
		response, _ := f.request(t, path, `{"task":"no"}`, guestFixtureToken, "")
		if response.StatusCode != http.StatusForbidden {
			t.Fatal("guest event token unlocked host frontend")
		}
	}
	if f.guestConnections.Load() != 0 {
		t.Fatal("guest credential reached guest connection")
	}
	if err := f.relay.ConfigureSubagents("fixture-session", hostFixtureToken,
		hostFixtureToken, nil); err == nil {
		t.Fatal("shared host/guest frontend token accepted")
	}
}

func TestHostRelayTranslatesFrontendHeadersAndStripsHostAPIAuth(t *testing.T) {
	f := newHostSubagentFixture(t)
	request, _ := http.NewRequest(http.MethodPost,
		"http://relay/api/v1/sessions/fixture-session/events", strings.NewReader(`{"marker":true}`))
	request.Header.Set(detachedtransport.ControlTokenHeader, hostFixtureToken)
	request.Header.Set(hostSessionEventTokenHeader, hostFixtureToken)
	request.Header.Set("Authorization", "Bearer host-provider-secret")
	request.Header.Set("X-API-Key", "host-api-secret")
	response, err := f.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatal(response.StatusCode)
	}
	guest := <-f.guestRequests
	if guest.header.Get(detachedtransport.ControlTokenHeader) != guestFixtureToken ||
		guest.header.Get(hostSessionEventTokenHeader) != guestFixtureToken ||
		guest.header.Get("Authorization") != "" || guest.header.Get("X-API-Key") != "" ||
		string(guest.body) != `{"marker":true}` {
		t.Fatal("frontend credential translation changed body or leaked host API authority")
	}
	request, _ = http.NewRequest(http.MethodPost,
		"http://relay/api/v1/sessions/fixture-session/events", strings.NewReader(`{}`))
	request.Header.Set(detachedtransport.ControlTokenHeader, hostFixtureToken)
	request.Header.Set(hostSessionEventTokenHeader, guestFixtureToken)
	response, err = f.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden || f.guestConnections.Load() != 1 {
		t.Fatal("untranslated guest event credential accepted at host")
	}
}

func TestHostRelayTranslatesBoundedControlExchangeBody(t *testing.T) {
	f := newHostSubagentFixture(t)
	body, _ := json.Marshal(map[string]any{
		"credential": hostFixtureToken, "version": 2,
		"identity":     map[string]any{"session_id": "fixture-session", "generation": 1},
		"acknowledged": 0,
	})
	response, _ := f.request(t, "/api/v1/detached/control/exchange", string(body),
		hostFixtureToken, "")
	if response.StatusCode != http.StatusOK {
		t.Fatal(response.StatusCode)
	}
	guest := <-f.guestRequests
	var exchange map[string]any
	if err := json.Unmarshal(guest.body, &exchange); err != nil {
		t.Fatal(err)
	}
	if exchange["credential"] != guestFixtureToken || exchange["version"] != float64(2) ||
		guest.header.Get(detachedtransport.ControlTokenHeader) != guestFixtureToken ||
		strings.Contains(string(guest.body), hostFixtureToken) {
		t.Fatal("control exchange body did not translate host-only credential")
	}
	for _, rejected := range []string{
		`{"credential":"` + guestFixtureToken + `"}`,
		`{"credential":"` + hostFixtureToken + `"} {}`,
		strings.Repeat("x", detachedtransport.MaxMessageBytes+1),
	} {
		response, _ := f.request(t, "/api/v1/detached/control/exchange", rejected,
			hostFixtureToken, "")
		if response.StatusCode == http.StatusOK {
			t.Fatal("invalid control exchange accepted")
		}
	}
	if f.guestConnections.Load() != 1 {
		t.Fatal("invalid exchange opened guest connection")
	}
}

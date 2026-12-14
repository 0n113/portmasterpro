//go:build linux && lukisaos

package control

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/safing/portmaster/base/api"
)

//nolint:paralleltest // Die Meldungen und die Filtersteuerung gelten für einen Dienst.
func TestLukisaOSPauseHTTPDenied(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	for _, seconds := range []string{"300", "900", "3600", "0", "-1", "9223372036854775807"} {
		_, err := c.handlePause(&api.Request{
			InputData: []byte("{\"duration\":" + seconds + "}"),
			AuthToken: &api.AuthToken{Read: api.PermitSelf, Write: api.PermitSelf},
		})
		if err == nil {
			_ = c.resume()
			t.Fatal("HTTP darf keine Pause ohne Bestätigung auslösen")
		}
		var status *api.HTTPStatusError
		if !errors.As(err, &status) || status.HTTPStatus() != http.StatusForbidden {
			t.Fatalf("unerwartete Antwort: %v", err)
		}
		if c.pauseInfo.Interception || c.resumeWorker != nil {
			t.Fatal("Abgelehnte Pause hat den Zustand geändert")
		}
	}
}

//nolint:paralleltest // Die Meldungen und die Filtersteuerung gelten für einen Dienst.
func TestLukisaOSPauseDeadline(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	defer c.endLocalPause()
	// Eine echte Unterbrechung der Übernahme wäre hier ein Zugriff auf nil.
	c.instance = &controlTestInstance{}
	if err := c.pause(5 * time.Minute); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.resume() }()
	if !LocalPauseActive() || !c.pauseInfo.Interception {
		t.Fatal("bestätigte Pause wurde nicht aktiv")
	}
	if err := c.resume(); err != nil || LocalPauseActive() || c.pauseInfo.Interception {
		t.Fatalf("vorzeitiges Fortsetzen fehlgeschlagen: %v", err)
	}
	for _, invalid := range []time.Duration{-time.Second, 0, time.Hour + time.Second} {
		if err := c.pause(invalid); err == nil || LocalPauseActive() {
			t.Fatal("ungültige Dauer akzeptiert")
		}
	}
	// Ein verspäteter Timer darf die eigentliche Frist nie verlängern.
	if err := c.pause(5 * time.Minute); err != nil {
		t.Fatal(err)
	}
	pauseUntil.Store(1)
	if LocalPauseActive() {
		t.Fatal("abgelaufene Pause gilt noch während der Timer aussteht")
	}
}

//nolint:paralleltest // Die Meldungen und die Filtersteuerung gelten für einen Dienst.
func TestLukisaOSPauseStop(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	defer func() { _ = c.resume() }()
	c.instance = &controlTestInstance{}
	if err := c.pause(5 * time.Minute); err != nil || !LocalPauseActive() {
		t.Fatal("Pause fehlte vor Dienstende")
	}
	if err := c.Stop(); err != nil || LocalPauseActive() || c.pauseInfo.Interception || c.resumeWorker != nil {
		t.Fatal("Pause blieb nach Dienstende erhalten")
	}
	assertNoPauseLeftovers(t, c)
}

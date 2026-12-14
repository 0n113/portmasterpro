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
	if err := c.pauseForTest(5 * time.Minute); err != nil {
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
		if err := c.pauseForTest(invalid); err == nil || LocalPauseActive() {
			t.Fatal("ungültige Dauer akzeptiert")
		}
	}
	// Ein verspäteter Timer darf die eigentliche Frist nie verlängern.
	if err := c.pauseForTest(5 * time.Minute); err != nil {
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
	if err := c.pauseForTest(5 * time.Minute); err != nil || !LocalPauseActive() {
		t.Fatal("Pause fehlte vor Dienstende")
	}
	if err := c.Stop(); err != nil || LocalPauseActive() || c.pauseInfo.Interception || c.resumeWorker != nil {
		t.Fatal("Pause blieb nach Dienstende erhalten")
	}
	assertNoPauseLeftovers(t, c)
}

//nolint:paralleltest // Gemeinsamer Dienstzustand.
func TestLukisaOSPauseSlowReset(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	defer func() { _ = c.resume() }()
	const duration = 5 * time.Minute
	var latest time.Time
	c.instance = &testFilterState{probe: func(enter bool) {
		if enter {
			// Das bestätigte Ende liegt bereits vor Beginn der Bereinigung fest.
			latest = time.Now().Add(duration)
			time.Sleep(25 * time.Millisecond)
		}
	}}
	earliest := time.Now().Add(duration)
	if err := c.pauseForTest(duration); err != nil {
		t.Fatal(err)
	}
	end := c.pauseInfo.TillTime
	const margin = 5 * time.Millisecond
	if end.Before(earliest.Add(-margin)) || end.After(latest.Add(margin)) {
		t.Fatalf("angezeigtes Ende um %v gegenüber Beginn der Bereinigung verschoben", end.Sub(latest))
	}
	now, err := sinceBoot()
	if err != nil {
		t.Fatal(err)
	}
	if remaining := time.Duration(pauseUntil.Load() - now); remaining >= duration-20*time.Millisecond || !LocalPauseActive() {
		t.Fatalf("die Bereinigung hat die Freigabe verlängert oder beendet, Restzeit %v", remaining)
	}
	info, ok := c.pauseNotification.EventData.(*PauseInfo)
	if !ok || !info.TillTime.Equal(end) || c.resumeWorker == nil {
		t.Fatal("Ende fehlt in Meldung oder Timer")
	}
}

//nolint:paralleltest // Gemeinsamer Dienstzustand.
func TestLukisaOSPauseExpiredDuringReset(t *testing.T) {
	for _, state := range []string{"Ein", "Pause", "Aus", "Einschaltfehler"} {
		t.Run(state, func(t *testing.T) {
			c := newTestControlWithInstance(t)
			defer c.mgr.Cancel()
			i := &testFilterState{}
			c.instance = i
			defer func() { i.fail = false; _ = c.resume() }()
			switch state {
			case "Pause":
				if err := c.pauseForTest(5 * time.Minute); err != nil {
					t.Fatal(err)
				}
			case "Aus":
				if err := c.disableForTest(); err != nil {
					t.Fatal(err)
				}
			case "Einschaltfehler":
				i.fail = true
				if c.resume() == nil || c.errorNotification == nil {
					t.Fatal("TEST-Fehlermeldung fehlt")
				}
				i.fail = false
			}
			previous, worker, failure := c.pauseInfo, c.resumeWorker, c.errorNotification
			until, generation := pauseUntil.Load(), LocalFilterGeneration()
			i.probe = func(enter bool) {
				if enter {
					time.Sleep(3 * time.Millisecond)
				}
			}
			if err := c.pauseForTest(time.Millisecond); err == nil {
				t.Fatal("vollständig verstrichene Pause als Erfolg bestätigt")
			}
			if pauseUntil.Load() != until || LocalFilterGeneration() != generation ||
				c.resumeWorker != worker || c.pauseInfo != previous || c.errorNotification != failure {
				t.Fatal("abgelaufene Anfrage hat den bisherigen Zustand überschrieben")
			}
		})
	}
}

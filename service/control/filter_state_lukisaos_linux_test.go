//go:build linux && lukisaos

package control

import (
	"errors"
	"testing"
	"time"

	"github.com/safing/portmaster/base/api"
)

func (*controlTestInstance) ResetLocalFilterState(bool) error { return nil }

type testFilterState struct {
	controlTestInstance
	probe    func(bool)
	shutting bool
	fail     bool
	changes  []bool
}

func (i *testFilterState) IsShuttingDown() bool { return i.shutting }

func (i *testFilterState) ResetLocalFilterState(enter bool) error {
	if i.probe != nil {
		i.probe(enter)
	}
	i.changes = append(i.changes, enter)
	if i.fail {
		return errors.New("TEST")
	}
	return nil
}

//nolint:paralleltest // Die Meldungen und die Filtersteuerung gelten für einen Dienst.
func TestLukisaOSResumeHTTPDenied(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	defer func() { _ = c.resume() }()
	if err := c.pauseForTest(5 * time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := c.handleResume(&api.Request{}); err == nil || !LocalPauseActive() {
		t.Fatal("HTTP hat die administrative Pause verändert")
	}
}

//nolint:paralleltest // Gemeinsamer Dienstzustand.
func TestLukisaOSFilterChange(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	i := &testFilterState{fail: true}
	defer func() {
		i.fail = false
		_ = c.resume()
	}()
	c.instance = i
	if c.pauseForTest(5*time.Minute) == nil || LocalPauseActive() {
		t.Fatal("Pause trotz fehlgeschlagenem Zustandswechsel")
	}
	i.fail = false
	if err := c.pauseForTest(5 * time.Minute); err != nil {
		t.Fatal(err)
	}
	i.fail = true
	if c.resume() == nil || LocalPauseActive() || c.pauseInfo.Interception {
		t.Fatal("Rückkehrfehler verschwiegen oder Filter blieb pausiert")
	}
	if c.pauseNotification != nil || c.errorNotification == nil || !c.errorNotification.ShowOnSystem ||
		c.errorNotification.AvailableActions == nil || c.errorNotification.Message == "TEST" {
		t.Fatal("Rückkehrfehler muss ohne technische Daten zur Wiederholung auffordern")
	}
	if len(i.changes) != 3 || !i.changes[0] || !i.changes[1] || i.changes[2] {
		t.Fatal("falsche Übergangsfolge")
	}
	i.fail = false
	if err := c.resume(); err != nil {
		t.Fatal(err)
	}
	assertNoPauseLeftovers(t, c)
}

//nolint:paralleltest // Gemeinsamer Dienstzustand.
func TestLukisaOSVerdictBoundary(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	defer c.endLocalPause()
	i := &testFilterState{probe: func(enter bool) {
		if verdictLock.TryRLock() {
			verdictLock.RUnlock()
			t.Error("Paketentscheidung während der Bereinigung möglich")
		}
		if !enter && LocalPauseActive() {
			t.Error("Freigabe reicht in die Bereinigung hinein")
		}
	}}
	c.instance = i
	BeginPacketVerdict()
	if verdictLock.TryLock() {
		verdictLock.Unlock()
		t.Error("laufende Entscheidung darf nicht überholt werden")
	}
	EndPacketVerdict()
	before := LocalFilterGeneration()
	if c.pauseForTest(5*time.Minute) != nil || c.disableForTest() != nil || c.resume() != nil || len(i.changes) != 3 || LocalFilterGeneration() != before+3 {
		t.Fatal("Wechsel zwischen Pause, Aus und Ein fehlgeschlagen")
	}
}

//nolint:paralleltest // Gemeinsamer Dienstzustand.
func TestLukisaOSResumeShutdown(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	i := &testFilterState{}
	c.instance = i
	defer func() {
		i.shutting = false
		_ = c.resume()
	}()
	if err := c.disableForTest(); err != nil {
		t.Fatal(err)
	}
	i.shutting = true
	if err := c.resume(); err == nil || !LocalFirewallDisabled() || len(i.changes) != 1 {
		t.Fatal("Einschalten beim Herunterfahren muss fehlschlagen")
	}
}

//nolint:paralleltest // Gemeinsamer Dienstzustand.
func TestLukisaOSDisableLifecycle(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	defer c.endLocalPause()
	i := &testFilterState{}
	c.instance = i
	if err := c.pauseForTest(5 * time.Minute); err != nil {
		t.Fatal(err)
	}
	i.fail = true
	if c.disableForTest() == nil || !LocalPauseActive() || LocalFirewallDisabled() || c.resumeWorker == nil {
		t.Fatal("abgelehntes Ausschalten hat die Pause überschrieben")
	}
	i.fail = false
	if err := c.disableForTest(); err != nil || c.resumeWorker != nil || !LocalPauseActive() || !LocalFirewallDisabled() ||
		!c.pauseInfo.Disabled || !c.pauseInfo.TillTime.IsZero() || c.pauseNotification.Title != "Firewall aus" || c.pauseNotification.AvailableActions == nil || len(c.pauseNotification.AvailableActions) != 0 {
		t.Fatalf("unbestätigter oder unklarer Zustand: %v", err)
	}
	if err := c.pauseForTest(5 * time.Minute); err != nil || LocalFirewallDisabled() || c.pauseInfo.Disabled || !LocalPauseActive() || c.resumeWorker == nil {
		t.Fatal("Wechsel zur befristeten Pause fehlgeschlagen")
	}
	if err := c.disableForTest(); err != nil {
		t.Fatal(err)
	}
	if err := c.resume(); err != nil || LocalPauseActive() || c.pauseInfo.Disabled || LocalFirewallDisabled() {
		t.Fatal("Einschalten fehlgeschlagen")
	}
	if err := c.disableForTest(); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); err != nil || LocalPauseActive() || LocalFirewallDisabled() || c.pauseInfo.Disabled {
		t.Fatal("Aus blieb nach Dienstende erhalten")
	}
	assertNoPauseLeftovers(t, c)
}

func (c *Control) disableForTest() error {
	return c.disableWithApproval(func() bool { return true })
}

//nolint:paralleltest // Gemeinsamer Dienstzustand.
func TestLukisaOSNoImplicitApproval(t *testing.T) {
	c := newTestControlWithInstance(t)
	defer c.mgr.Cancel()
	defer c.endLocalPause()
	i := &testFilterState{}
	c.instance = i
	if c.pause(5*time.Minute) == nil || c.disableWithApproval(nil) == nil || LocalPauseActive() || len(i.changes) != 0 {
		t.Fatal("Freigabe ohne abschließende Prüfung")
	}
}

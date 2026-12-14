//go:build linux && lukisaos

package control

import (
	"errors"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const localPause = true
const disabledUntilRestart int64 = -1

type filterInstance interface {
	ResetLocalFilterState(enter bool) error
}

// Die Freigabe gehört nur zum laufenden Kern. CLOCK_BOOTTIME zählt Bereitschaft
// und Ruhezustand mit und lässt sich durch Änderungen der Uhrzeit nicht verlängern.
// Bei inaktivem Zustand genügt ein atomarer Lesezugriff.
var pauseUntil atomic.Int64

func sinceBoot() (int64, error) {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); err != nil {
		return 0, err
	}
	return now.Nano(), nil
}

func (c *Control) beginLocalPause(duration time.Duration) error {
	if duration <= 0 || duration > time.Hour {
		return errors.New("invalid pause duration")
	}
	now, err := sinceBoot()
	if err != nil {
		return err
	}
	if err := c.instance.ResetLocalFilterState(true); err != nil {
		return err
	}
	pauseUntil.Store(now + int64(duration))
	c.pauseInfo.Disabled = false
	return nil
}

// LocalPauseActive begrenzt die Entscheidung für jedes einzelne Paket auch
// dann, wenn der Anzeigetimer nach dem Aufwachen noch nicht gelaufen ist.
func LocalPauseActive() bool {
	deadline := pauseUntil.Load()
	if deadline <= 0 {
		return deadline == disabledUntilRestart
	}
	now, err := sinceBoot()
	return err == nil && now < deadline && pauseUntil.Load() == deadline
}

func (c *Control) endLocalPause() {
	pauseUntil.Store(0)
}

// LocalFirewallDisabled unterscheidet den bestätigten Aus-Zustand von einer Pause.
func LocalFirewallDisabled() bool { return pauseUntil.Load() == disabledUntilRestart }

// Nur die lokale Autorisierungsstelle darf diesen Wechsel anfordern.
// Die Entscheidung wird weder gespeichert noch in einen neuen Kern übernommen.
func (c *Control) disableFirewall() error {
	c.locker.Lock()
	defer c.locker.Unlock()
	if c.instance.IsShuttingDown() {
		return errors.New("system is shutting down")
	}
	if err := c.instance.ResetLocalFilterState(true); err != nil {
		return err
	}
	c.stopResumeWorker()
	pauseUntil.Store(disabledUntilRestart)
	c.pauseInfo = PauseInfo{Interception: true, Disabled: true}
	c.updateStatesAndNotify()
	return nil
}

// Schon vor der Bereinigung wieder filtern. Auch ein Fehler darf die Freigabe
// nicht verlängern. Bei erneutem Fortsetzen ist ein zweiter Versuch möglich.
func (c *Control) resumeLocalFilter() error {
	c.endLocalPause()
	err := c.instance.ResetLocalFilterState(false)
	c.pauseInfo = PauseInfo{}
	if err != nil {
		// Vor der Fehlermeldung den nun ungültigen Pausenhinweis entfernen.
		c.updateStatesAndNotify()
	}
	return err
}

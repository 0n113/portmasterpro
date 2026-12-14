//go:build linux && lukisaos

package control

import (
	"errors"
	"sync"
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

// Änderungen am Filterzustand und das Setzen von Paketmarken dürfen
// einander nicht überholen. Die Sperre gilt nur für die letzte Entscheidung.
var verdictLock sync.RWMutex
var filterGeneration atomic.Uint64

// LocalFilterGeneration macht auch kurze Zustandswechsel während einer Messung sichtbar.
func LocalFilterGeneration() uint64 { return filterGeneration.Load() }

// BeginPacketVerdict beginnt eine einzelne Entscheidung vor der letzten Prüfung.
func BeginPacketVerdict() { verdictLock.RLock() }

// EndPacketVerdict beendet die Entscheidung nach der Übergabe an den Kernel.
func EndPacketVerdict() { verdictLock.RUnlock() }

func sinceBoot() (int64, error) {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); err != nil {
		return 0, err
	}
	return now.Nano(), nil
}

func (c *Control) beginLocalPause(duration time.Duration, valid func() bool) error {
	if duration <= 0 || duration > time.Hour {
		return errors.New("invalid pause duration")
	}
	now, err := sinceBoot()
	if err != nil {
		return err
	}
	deadline, err := c.allowLocalTraffic(now+int64(duration), valid)
	if err != nil {
		return err
	}
	c.stopResumeWorker()
	c.pauseInfo = PauseInfo{Interception: true}
	c.startResumeWorkerAt(deadline)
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

func (c *Control) allowLocalTraffic(until int64, valid func() bool) (time.Time, error) {
	if valid == nil {
		return time.Time{}, errPauseBus
	}
	verdictLock.Lock()
	defer verdictLock.Unlock()
	if !valid() {
		return time.Time{}, errPauseBus
	}
	if c.instance.IsShuttingDown() {
		return time.Time{}, errors.New("system is shutting down")
	}
	if err := c.instance.ResetLocalFilterState(true); err != nil {
		return time.Time{}, err
	}
	if !valid() {
		return time.Time{}, errPauseBus
	}
	if c.instance.IsShuttingDown() {
		return time.Time{}, errors.New("system is shutting down")
	}
	var deadline time.Time
	if until != disabledUntilRestart {
		// Wartezeit und Bereinigung zählen zur bestätigten Frist. Erst
		// nach der letzten Prüfung den bisherigen Zustand ersetzen.
		now, err := sinceBoot()
		if err != nil {
			return time.Time{}, err
		}
		if now >= until {
			return time.Time{}, errors.New("pause expired during filter reset")
		}
		deadline = time.Now().Add(time.Duration(until - now))
	}
	pauseUntil.Store(until)
	filterGeneration.Add(1)
	return deadline, nil
}

func (c *Control) endLocalPause() {
	if pauseUntil.Swap(0) != 0 {
		filterGeneration.Add(1)
	}
}

// LocalFirewallDisabled unterscheidet den bestätigten Aus-Zustand von einer Pause.
func LocalFirewallDisabled() bool { return pauseUntil.Load() == disabledUntilRestart }

// Nur die lokale Autorisierungsstelle darf diesen Wechsel anfordern.
// Die Entscheidung wird weder gespeichert noch in einen neuen Kern übernommen.
func (c *Control) disableWithApproval(valid func() bool) error {
	c.locker.Lock()
	defer c.locker.Unlock()
	if c.instance.IsShuttingDown() {
		return errors.New("system is shutting down")
	}
	if _, err := c.allowLocalTraffic(disabledUntilRestart, valid); err != nil {
		return err
	}
	c.stopResumeWorker()
	c.pauseInfo = PauseInfo{Interception: true, Disabled: true}
	c.updateStatesAndNotify()
	return nil
}

// Schon vor der Bereinigung wieder filtern. Auch ein Fehler darf die Freigabe
// nicht verlängern. Bei erneutem Fortsetzen ist ein zweiter Versuch möglich.
func (c *Control) resumeLocalFilter() error {
	c.endLocalPause()
	verdictLock.Lock()
	err := c.instance.ResetLocalFilterState(false)
	verdictLock.Unlock()
	c.pauseInfo = PauseInfo{}
	if err != nil {
		// Vor der Fehlermeldung den nun ungültigen Pausenhinweis entfernen.
		c.updateStatesAndNotify()
	}
	return err
}

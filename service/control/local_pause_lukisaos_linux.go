//go:build linux && lukisaos

package control

import (
	"errors"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const localPause = true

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

func beginLocalPause(duration time.Duration) error {
	if duration <= 0 || duration > time.Hour {
		return errors.New("invalid pause duration")
	}
	now, err := sinceBoot()
	if err != nil {
		return err
	}
	pauseUntil.Store(now + int64(duration))
	return nil
}

// LocalPauseActive begrenzt die Entscheidung für jedes einzelne Paket auch
// dann, wenn der Anzeigetimer nach dem Aufwachen noch nicht gelaufen ist.
func LocalPauseActive() bool {
	deadline := pauseUntil.Load()
	if deadline == 0 {
		return false
	}
	now, err := sinceBoot()
	return err == nil && now < deadline && pauseUntil.Load() == deadline
}

func (c *Control) endLocalPause() {
	pauseUntil.Store(0)
}

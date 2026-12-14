//go:build linux && lukisaos

package compat

import (
	"context"
	"errors"
	"testing"
)

func TestLukisaOSSelfcheckPause(t *testing.T) {
	t.Parallel()

	failure := errors.New("TEST")
	paused := true
	var generation uint64
	run := func(probe func()) (*systemIssue, error) {
		return selfcheckWithFilter(t.Context(),
			func() bool { return paused }, func() uint64 { return generation },
			func(context.Context) (*systemIssue, error) {
				probe()
				return systemIntegrationIssue, failure
			},
		)
	}
	skipped := func(probe func()) {
		t.Helper()
		if issue, err := run(probe); issue != nil || !errors.Is(err, errSelfcheckSkipped) {
			t.Error("unterbrochener Selbsttest wurde als Fehler gewertet")
		}
	}

	// Sowohl Pause als auch Aus liefern LocalPauseActive. Auch nach der
	// Warnschwelle darf dabei kein Prüfpaket versendet werden.
	for range selfcheckFailThreshold + 1 {
		skipped(func() { t.Fatal("Prüfung trotz Pause gestartet") })
	}
	paused = false
	skipped(func() {
		paused = true
		generation++
	})
	paused = false
	generation++
	// Eine kurze Pause kann vor der fehlenden Antwort schon beendet sein.
	skipped(func() { generation += 2 })
	if issue, err := run(func() {}); issue != systemIntegrationIssue || !errors.Is(err, failure) {
		t.Fatal("echter Prüffehler nach dem Einschalten wurde verworfen")
	}
}

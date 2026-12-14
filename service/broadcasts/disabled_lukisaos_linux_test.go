//go:build linux && lukisaos

package broadcasts

import (
	"testing"

	"github.com/safing/portmaster/base/api"
)

//nolint:paralleltest // Die Endpunkte und die Startmarkierung sind prozessweit.
func TestLukisaOSBroadcastsDisabled(t *testing.T) {
	b, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Manager().Cancel()
	for _, path := range []string{"broadcasts/matching-data", "broadcasts/reset-state", "broadcasts/simulate"} {
		if endpoint, _ := api.GetEndpointByPath(path); endpoint != nil {
			t.Errorf("%s ist registriert", path)
		}
	}
	if t.Failed() {
		return
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	started := true
	startOnce.Do(func() { started = false })
	if started {
		t.Fatal("Dienst für externe Mitteilungen wurde eingeplant")
	}
}

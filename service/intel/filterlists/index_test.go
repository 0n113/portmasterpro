package filterlists

import (
	"testing"

	"github.com/safing/structures/dsd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//nolint:paralleltest // Die Prüfung wechselt den lokalen Intel-Stand im selben Modul.
func TestListIndexRefresh(t *testing.T) {
	i := testListModule(t)
	check := func(t *testing.T, suffix string) {
		t.Helper()
		ids, err := ResolveListIDs([]string{"TEST"})
		require.NoError(t, err)
		assert.Equal(t, []string{"TEST-" + suffix}, ids)
		assert.Equal(t, []string{"TEST-Ausnahme-" + suffix}, GetUnbreakFilterListIDs())
	}
	// Auch bei gezielter Auswahl eines Untertests den vorherigen Stand aufbauen.
	load := func(name, version, suffix string) {
		t.Helper()
		i.install(t, version, testListData(t, version, suffix))
		err := updateListIndex()
		t.Run(name, func(t *testing.T) {
			require.NoError(t, err)
			check(t, suffix)
		})
	}
	load("Start", "1.0.0", "A")
	load("GleicherStand", "1.0.0", "A")
	load("Wechsel", "2.0.0", "B")

	i.install(t, "3.0.0", []byte{dsd.JSON, '{'})
	err := updateListIndex()
	t.Run("Fehler", func(t *testing.T) {
		require.Error(t, err)
		check(t, "B")
	})
	load("Wiederholung", "3.0.0", "C")
	load("Rueckweg", "1.0.0", "A")
}

package filterlists

import (
	"testing"

	"github.com/safing/structures/dsd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safing/portmaster/service/mgr"
	"github.com/safing/portmaster/service/updates"
)

//nolint:paralleltest // Die Prüfung nutzt den gemeinsamen Modulstatus und Cache.
func TestListUpdateCandidates(t *testing.T) {
	i := testListModule(t)
	loaded := filterListsLoaded
	filterListsLoaded = make(chan struct{})
	close(filterListsLoaded)
	t.Cleanup(func() {
		filterListsLoaded = loaded
		require.NoError(t, cache.Delete(filterListCacheVersionKey))
	})
	const current = "2.0.0"
	require.NoError(t, setCacheDatabaseVersion(current))
	data := testListData(t, current, "A")
	warning := mgr.State{ID: filterlistsUpdateFailed, Type: mgr.StateTypeWarning}
	checkWarning := func(t *testing.T) {
		t.Helper()
		states := module.states.Export().States
		require.Len(t, states, 1)
		require.Equal(t, warning.ID, states[0].ID)
		require.Equal(t, warning.Type, states[0].Type)
	}
	t.Run("AlleDateienFehlen", func(t *testing.T) {
		// Vor der ersten erfolgreichen Übernahme ist kein Index aktiv.
		i.updater = &updates.Updater{}
		module.states.Add(warning)
		assert.Error(t, tryListUpdate(t.Context()))
		checkWarning(t)
	})
	t.Run("AlleVersionenUngueltig", func(t *testing.T) {
		i.install(t, current, data, "TEST", "TEST", "TEST")
		module.states.Remove(warning.ID)
		assert.Error(t, tryListUpdate(t.Context()))
		checkWarning(t)
	})
	t.Run("BereitsAktuell", func(t *testing.T) {
		i.install(t, current, data, current, current, current)
		module.states.Add(warning)
		require.NoError(t, tryListUpdate(t.Context()))
		require.Empty(t, module.states.Export().States)
	})
	t.Run("ParallelePruefung", func(t *testing.T) {
		module.states.Add(warning)
		updateInProgress.Set()
		defer updateInProgress.UnSet()
		require.NoError(t, tryListUpdate(t.Context()))
		checkWarning(t)
	})
	t.Run("NurIndexWechselt", func(t *testing.T) {
		i.install(t, current, data, current, current, current)
		require.NoError(t, tryListUpdate(t.Context()))
		previous := listsUpdatedHooks
		t.Cleanup(func() { listsUpdatedHooks = previous })
		calls := 0
		OnListsUpdated(func() { calls++ })
		const next = "3.0.0"
		i.install(t, next, []byte{dsd.JSON, '{'}, current, current, current)
		assert.EqualError(t, tryListUpdate(t.Context()), "failed to update list index: invalid filter list index data")
		assert.Equal(t, 0, calls)
		assert.NotEmpty(t, module.states.Export().States)
		i.install(t, next, testListData(t, next, "B"), current, current, current)
		require.NoError(t, tryListUpdate(t.Context()))
		require.Empty(t, module.states.Export().States)
		assert.Equal(t, 1, calls)
		require.NoError(t, tryListUpdate(t.Context()))
		assert.Equal(t, 1, calls)
	})
	t.Run("EinGueltigerKandidat", func(t *testing.T) {
		i.install(t, current, data, "TEST", "3.0.0", "TEST")
		files, err := getUpgradableFiles()
		require.NoError(t, err)
		require.Len(t, files, 1)
		require.Equal(t, intermediateListFilePath, files[0].Filename)
	})
}

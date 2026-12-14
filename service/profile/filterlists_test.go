package profile

import (
	"errors"
	"testing"
)

//nolint:paralleltest // Die Liste aktiver Profile wird im Paket geteilt.
func TestReloadProfilesAfterIndexRepair(t *testing.T) {
	profile := New(&Profile{ID: "TEST-Indexwechsel", Source: SourceLocal})
	addActiveProfile(profile)
	t.Cleanup(func() { removeTestLayeredProfile(profile.ID) })

	profile.applyFilterLists(nil, errors.New("TEST-Index vorübergehend unlesbar"))
	if profile.filterListsSet || !profile.filterListsPending.Load() {
		t.Fatal("Ein Profil mit eigenen Listen muss auf die Reparatur warten")
	}
	reloadProfilesWithPendingFilterLists()
	if !profile.IsOutdated() {
		t.Fatal("Das fehlerhafte Profil wurde nach der Reparatur übergangen")
	}

	fresh := New(&Profile{ID: profile.ID, Source: SourceLocal})
	fresh.applyFilterLists([]string{"TEST-A"}, nil)
	if !fresh.filterListsSet || fresh.filterListsPending.Load() ||
		len(fresh.filterListIDs) != 1 || fresh.filterListIDs[0] != "TEST-A" {
		t.Error("Das neu geladene Profil hat die eigenen Listen nicht übernommen")
	}
}

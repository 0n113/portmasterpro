package profile

import "testing"

func TestReloadProfilesWithPendingFilterLists(t *testing.T) {
	t.Parallel()

	pending := &Profile{Source: SourceLocal, ID: "pending-filterlists"}
	pending.prepProfile()
	pending.filterListsPending.Store(true)

	resolved := &Profile{Source: SourceLocal, ID: "resolved-filterlists"}
	resolved.prepProfile()

	addActiveProfile(pending)
	addActiveProfile(resolved)
	t.Cleanup(func() {
		activeProfilesLock.Lock()
		defer activeProfilesLock.Unlock()
		delete(activeProfiles, pending.ScopedID())
		delete(activeProfiles, resolved.ScopedID())
	})

	reloadProfilesWithPendingFilterLists()

	if !pending.IsOutdated() {
		t.Error("profile with pending filter lists should be marked as outdated")
	}
	if resolved.IsOutdated() {
		t.Error("profile with resolved filter lists should not be marked as outdated")
	}
}

//nolint:paralleltest // Die Liste aktiver Profile wird im Paket geteilt.
func TestReloadProfilesAfterFilterListUpdate(t *testing.T) {
	activate := func(id string, own bool, ids ...string) *Profile {
		p := &Profile{ID: id, Source: SourceLocal, filterListsSet: own, filterListIDs: ids}
		p.prepProfile()
		addActiveProfile(p)
		t.Cleanup(func() { removeTestLayeredProfile(id) })
		return p
	}
	resolved := activate("TEST-Lokal", true, "TEST-A")
	empty := activate("TEST-OhneTreffer", true)
	inherited := activate("TEST-Geerbt", false)

	reloadProfilesWithPendingFilterLists()
	if resolved.IsOutdated() || empty.IsOutdated() || inherited.IsOutdated() {
		t.Fatal("Ein gewöhnlicher Konfigurationswechsel darf aufgelöste Profile nicht verwerfen")
	}

	// Nach einer Indexänderung kann auch eine zuvor leere Kategorie Quellen enthalten.
	reloadProfilesWithResolvedFilterLists()
	if !resolved.IsOutdated() || !empty.IsOutdated() {
		t.Error("Profile mit eigenen Filterlisten müssen den neuen Index übernehmen")
	}
	if inherited.IsOutdated() {
		t.Error("Ein Profil ohne eigene Listen erbt weiter den globalen Stand")
	}

	replacement := activate(resolved.ID, true, "TEST-B")
	reloadProfilesWithPendingFilterLists()
	if replacement.IsOutdated() {
		t.Error("Der nächste globale Wiederholungsversuch darf keinen weiteren Wechsel auslösen")
	}
}

//nolint:paralleltest // Die Liste aktiver Profile wird im Paket geteilt.
func TestReloadProfilesDuringFilterListEdit(t *testing.T) {
	p := New(&Profile{ID: "TEST-Bearbeitung", Source: SourceLocal})
	addActiveProfile(p)
	t.Cleanup(func() { removeTestLayeredProfile(p.ID) })

	// Wie beim erneuten Parsen nach einer Profilbearbeitung unter Schreibsperre.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 200 {
			p.Lock()
			p.filterListsSet = i%2 == 1
			p.Unlock()
		}
	}()
	for range 200 {
		reloadProfilesWithResolvedFilterLists()
	}
	<-done
	reloadProfilesWithResolvedFilterLists()
	if !p.IsOutdated() {
		t.Error("Änderung der eigenen Listen wurde nicht erkannt")
	}
}

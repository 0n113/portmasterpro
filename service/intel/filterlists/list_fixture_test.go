package filterlists

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/safing/jess"
	"github.com/safing/structures/dsd"
	"github.com/stretchr/testify/require"

	"github.com/safing/portmaster/base/database"
	_ "github.com/safing/portmaster/base/database/storage/hashmap"
	"github.com/safing/portmaster/service/configure"
	"github.com/safing/portmaster/service/mgr"
	"github.com/safing/portmaster/service/updates"
)

type testListInstance struct {
	instance
	updater *updates.Updater
}

func (i *testListInstance) IntelUpdates() *updates.Updater { return i.updater }

var initTestListDB sync.Once

func testListModule(t *testing.T) *testListInstance {
	t.Helper()
	initTestListDB.Do(func() {
		require.NoError(t, database.Initialize(t.TempDir()))
		_, err := database.Register(&database.Database{Name: "cache", Description: "TEST", StorageType: "hashmap"})
		require.NoError(t, err)
	})
	previous, previousIDs := module, GetUnbreakFilterListIDs()
	t.Cleanup(func() {
		module = previous
		unbreakIDsLock.Lock()
		unbreakIDs = previousIDs
		unbreakIDsLock.Unlock()
		require.NoError(t, cache.Delete(filterListIndexKey))
	})
	i := &testListInstance{}
	m := mgr.New("TEST-Filterlisten")
	module = &FilterLists{mgr: m, states: m.NewStateMgr(), instance: i}
	return i
}

// Nur signierte, lokale TEST-Dateien. Der Updater wird nicht gestartet.
func (i *testListInstance) install(t *testing.T, version string, data []byte, listVersions ...string) {
	t.Helper()
	key, err := jess.GenerateSignet("Ed25519", 0)
	require.NoError(t, err)
	require.NoError(t, key.AssignUUID())
	key.Info = &jess.SignetInfo{Name: "TEST-Intel"}
	require.NoError(t, key.StoreKey())
	public, err := key.AsRecipient()
	require.NoError(t, err)
	trust := jess.NewMemTrustStore()
	require.NoError(t, trust.StoreSignet(public))
	cfg := updates.Config{
		Name: configure.DefaultIntelIndexName, Directory: t.TempDir(), DownloadDirectory: t.TempDir(),
		PurgeDirectory: t.TempDir(), IndexFile: "index.json", Verify: trust,
	}
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, listIndexFilePath), data, 0o600))
	index := &updates.Index{
		Name: cfg.Name, Version: version, Published: time.Now().Add(-time.Minute),
		Artifacts: []*updates.Artifact{{Filename: listIndexFilePath, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}},
	}
	names := [...]string{baseListFilePath, intermediateListFilePath, urgentListFilePath, "geoipv4.mmdb", "geoipv6.mmdb"}
	for n, name := range names {
		v := version
		if n < len(listVersions) {
			v = listVersions[n]
		}
		content := []byte("TEST-" + name)
		require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, name), content, 0o600))
		index.Artifacts = append(index.Artifacts, &updates.Artifact{
			Filename: name, Version: v, SHA256: fmt.Sprintf("%x", sha256.Sum256(content)),
		})
	}
	signed, err := index.Export(key, nil)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, cfg.IndexFile), signed, 0o600))
	i.updater, err = updates.New(nil, "TEST", cfg)
	require.NoError(t, err)
	_, err = i.updater.GetFile(listIndexFilePath)
	require.NoError(t, err)
}

func testListData(t *testing.T, version, suffix string) []byte {
	t.Helper()
	data, err := dsd.Dump(&ListIndexFile{
		Version:    "v" + version,
		Categories: []Category{{ID: "TEST"}, {ID: "TEST-Kind", Parent: "TEST"}, {ID: "UNBREAK"}},
		Sources:    []Source{{ID: "TEST-" + suffix, Category: "TEST-Kind"}, {ID: "TEST-Ausnahme-" + suffix, Category: "UNBREAK"}},
	}, dsd.JSON)
	require.NoError(t, err)
	return data
}

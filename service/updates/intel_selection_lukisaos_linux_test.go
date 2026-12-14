//go:build linux && lukisaos

package updates

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/safing/portmaster/service/configure"
)

var (
	testIntelAllowed = []string{"base.dsdl", "intermediate.dsdl", "urgent.dsdl", "index.dsd", "geoipv4.mmdb", "geoipv6.mmdb"}
	testIntelOther   = []string{"notifications.yaml", "news.yaml", "main-intel.yaml", "Base.dsdl", "geoipv6.mmdb.gz"}
)

// Alle Antworten stammen aus dem Speicher. Kein Aufruf verlässt den Test.
type intelTestTransport struct {
	data      map[string][]byte
	requested []string
}

func (m *intelTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	m.requested = append(m.requested, url)
	data, ok := m.data[url]
	if !ok {
		return nil, fmt.Errorf("ungeplante TEST-Anfrage %s", url)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data)), Header: make(http.Header), Request: req}, nil
}

func intelTestURL(name string) string {
	if name == "geoipv4.mmdb" || name == "geoipv6.mmdb" {
		return "https://updates.safing.io/all/intel/geoip/TEST-" + name + ".gz"
	}
	return "https://updates.safing.io/all/intel/lists/TEST-" + name
}

func intelSelectionFixture(t *testing.T, dir string, names []string) (Config, *intelTestTransport) {
	t.Helper()
	key, trust := newSigningKey(t, "TEST-Intel")
	cfg := Config{Name: configure.DefaultIntelIndexName, Directory: t.TempDir(), DownloadDirectory: t.TempDir(), PurgeDirectory: t.TempDir(), IndexFile: "index.json", Verify: trust, AutoDownload: true, AutoApply: true}
	local := map[string]string{"alt": cfg.Directory, "offline": cfg.DownloadDirectory, "rueckweg": cfg.PurgeDirectory}[dir]
	tx := &intelTestTransport{data: make(map[string][]byte)}
	index := Index{Name: cfg.Name, Version: "1.2.3", Published: time.Now().Add(-time.Minute)}
	for _, name := range names {
		data := []byte("TEST-" + name)
		artifact := &Artifact{Filename: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
		if name == "base.dsdl" {
			artifact.Platform = currentPlatform
		}
		if local == "" {
			url := intelTestURL(name)
			tx.data[url] = data
			artifact.URLs = []string{url}
		} else {
			require.NoError(t, os.WriteFile(filepath.Join(local, name), data, 0o600))
		}
		index.Artifacts = append(index.Artifacts, artifact)
	}
	// Eine gleichnamige Datei für eine andere Plattform darf nie hinzukommen.
	index.Artifacts = append(index.Artifacts, &Artifact{Filename: "urgent.dsdl", Platform: "TEST_other"})
	raw, err := index.Export(key, nil)
	require.NoError(t, err)
	tx.data[configure.DefaultIntelIndexURLs[0]] = raw
	if local != "" {
		require.NoError(t, os.WriteFile(filepath.Join(local, cfg.IndexFile), raw, 0o600))
	}
	return cfg, tx
}

func assertIntelSelection(t *testing.T, u *Updater, tx *intelTestTransport) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(u.cfg.Directory, u.cfg.IndexFile))
	require.NoError(t, err)
	require.Equal(t, tx.data[configure.DefaultIntelIndexURLs[0]], raw)
	_, err = ParseIndex(raw, u.cfg.Platform, u.cfg.Verify)
	require.NoError(t, err)
	index, err := u.GetIndex()
	require.NoError(t, err)
	require.Len(t, index.Artifacts, len(testIntelAllowed))
	files, err := u.GetFiles()
	require.NoError(t, err)
	require.Len(t, files, len(testIntelAllowed))
	for _, name := range testIntelAllowed {
		_, err = u.GetFile(name)
		require.NoError(t, err)
	}
	for _, name := range testIntelOther {
		_, err = u.GetFile(name)
		require.ErrorIs(t, err, ErrNotFound)
	}
}

func checkIntelMode(t *testing.T, cfg Config) {
	t.Helper()
	for _, name := range testIntelAllowed {
		info, err := os.Stat(filepath.Join(cfg.Directory, name))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	}
}

func TestLukisaOSIntelDownloadSelection(t *testing.T) {
	t.Parallel()
	cfg, tx := intelSelectionFixture(t, "", slices.Concat(testIntelAllowed, testIntelOther))
	u, err := New(nil, "TEST", cfg)
	require.NoError(t, err)
	d := NewDownloader(u, configure.DefaultIntelIndexURLs)
	d.httpClient.Transport = tx
	require.NoError(t, d.updateIndex(t.Context()))
	require.NoError(t, d.downloadArtifacts(t.Context()))
	for _, name := range []string{cfg.IndexFile, "base.dsdl"} {
		info, err := os.Stat(filepath.Join(cfg.DownloadDirectory, name))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	}
	expected := []string{configure.DefaultIntelIndexURLs[0]}
	for _, name := range testIntelAllowed {
		expected = append(expected, intelTestURL(name))
	}
	require.ElementsMatch(t, expected, tx.requested)
	require.NoError(t, u.upgrade(d, true))
	assertIntelSelection(t, u, tx)
	checkIntelMode(t, cfg)
	for _, name := range testIntelOther {
		require.NoFileExists(t, filepath.Join(cfg.Directory, name))
	}
}

func TestLukisaOSIntelLocalSelection(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"alt", "offline", "rueckweg"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			cfg, tx := intelSelectionFixture(t, mode, slices.Concat(testIntelAllowed, testIntelOther))
			switch mode {
			case "alt":
				// Ein veralteter, nicht genutzter Anhang darf die benötigten Daten nicht sperren.
				require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, "notifications.yaml"), []byte("TEST-alt"), 0o600))
			case "rueckweg":
				require.NoError(t, os.WriteFile(filepath.Join(cfg.PurgeDirectory, upgradeMarkerName), []byte("TEST"), 0o600))
			}
			u, err := New(nil, "TEST", cfg)
			require.NoError(t, err)
			if mode == "offline" {
				require.NoError(t, u.ForceUpdate())
			}
			if mode != "alt" {
				checkIntelMode(t, cfg)
				for _, name := range testIntelOther {
					require.NoFileExists(t, filepath.Join(cfg.Directory, name))
				}
			}
			assertIntelSelection(t, u, tx)
		})
	}
}

func TestLukisaOSIntelCacheSelection(t *testing.T) {
	t.Parallel()
	cfg, _ := intelSelectionFixture(t, "alt", slices.Concat(testIntelAllowed, testIntelOther))
	u, err := New(nil, "TEST", cfg)
	require.NoError(t, err)
	d := NewDownloader(u, nil)
	d.index = u.index
	require.NoError(t, d.gatherExistingFiles(cfg.Directory))
	require.Len(t, d.existingFiles, len(testIntelAllowed))
	for _, path := range d.existingFiles {
		require.Contains(t, testIntelAllowed, filepath.Base(path))
	}
}

func TestLukisaOSIntelInvalidSelection(t *testing.T) {
	t.Parallel()
	for _, names := range [][]string{testIntelOther, slices.Concat(testIntelAllowed, []string{intelTestFile})} {
		cfg, _ := intelSelectionFixture(t, "alt", names)
		u, err := New(nil, "TEST", cfg)
		require.NoError(t, err)
		requireIntelUnavailable(t, u)
	}
}

func TestLukisaOSIntelIncompleteSet(t *testing.T) {
	t.Parallel()
	for n, name := range testIntelAllowed {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			names := slices.Delete(slices.Clone(testIntelAllowed), n, n+1)
			cfg, _ := intelSelectionFixture(t, "alt", slices.Concat(names, testIntelOther))
			u, err := New(nil, "TEST", cfg)
			require.NoError(t, err)
			requireIntelUnavailable(t, u)
		})
	}
}

func TestLukisaOSIntelPartialUpgrade(t *testing.T) {
	t.Parallel()
	cfg, signed, _ := intelFixture(t)
	idx, err := ParseIndex(signed, currentPlatform, cfg.Verify)
	require.NoError(t, err)
	key, trust := newSigningKey(t, "TEST-Teilbestand")
	cfg.Verify = trust
	full, err := idx.Export(key, nil)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, cfg.IndexFile), full, 0o600))
	u, err := New(nil, "TEST", cfg)
	require.NoError(t, err)
	before := snapshotDir(t, cfg.Directory)
	// Eine neuere, korrekt signierte Einzeldatei darf beim Offline-Update
	// auch mit erzwungener Versionsübernahme den vollständigen Satz nicht ersetzen.
	idx.Version = "1.2.4"
	idx.Artifacts = slices.DeleteFunc(idx.Artifacts, func(a *Artifact) bool { return a.Filename != "urgent.dsdl" })
	require.Len(t, idx.Artifacts, 1)
	partial, err := idx.Export(key, nil)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.DownloadDirectory, cfg.IndexFile), partial, 0o600))
	require.Error(t, u.ForceUpdate())
	compareSnapshots(t, before, snapshotDir(t, cfg.Directory))
	require.False(t, u.hasUpgradeMarker())
	active, err := u.GetIndex()
	require.NoError(t, err)
	require.Equal(t, "1.2.3", active.Version)
	require.Len(t, active.Artifacts, len(testIntelAllowed))
}

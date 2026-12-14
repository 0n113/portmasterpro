//go:build linux && lukisaos

package updates

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/safing/portmaster/service/configure"
)

const intelTestFile = "TEST-filterliste"

func intelFixture(t *testing.T) (cfg Config, signed, unsigned []byte) {
	t.Helper()
	key, trust := newSigningKey(t, "TEST-Intel")
	cfg = Config{Name: configure.DefaultIntelIndexName, Directory: t.TempDir(), DownloadDirectory: t.TempDir(), PurgeDirectory: t.TempDir(), IndexFile: "index.json", Verify: trust, AutoCheck: true, AutoDownload: true, AutoApply: true}
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, intelTestFile), []byte("TEST-Daten"), 0o600))
	index, err := GenerateIndexFromDir(cfg.Directory, IndexScanConfig{Name: cfg.Name, Version: "1.2.3"})
	require.NoError(t, err)
	index.Published = time.Now().Add(-time.Minute)
	signed, err = index.Export(key, nil)
	require.NoError(t, err)
	unsigned, err = index.Export(nil, nil)
	require.NoError(t, err)
	return cfg, signed, unsigned
}

func requireIntelUnavailable(t *testing.T, u *Updater) {
	t.Helper()
	file, err := u.GetFile(intelTestFile)
	require.Error(t, err)
	require.Nil(t, file)
	files, err := u.GetFiles()
	require.Error(t, err)
	require.Empty(t, files)
	idx, err := u.GetIndex()
	require.Error(t, err)
	require.Nil(t, idx)
	require.True(t, u.missingResources())
}

func TestLukisaOSIntelInvalidIndex(t *testing.T) {
	t.Parallel()
	for _, tc := range []string{"fehlt", "ungueltig", "unsigniert", "fremd", "ohne Schluessel"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			cfg, signed, unsigned := intelFixture(t)
			switch tc {
			case "fehlt":
				signed = nil
			case "ungueltig":
				signed = []byte("TEST")
			case "unsigniert":
				signed = unsigned
			case "fremd":
				_, cfg.Verify = newSigningKey(t, "TEST-fremd")
			case "ohne Schluessel":
				cfg.Verify = nil
				signed = unsigned
			}
			if signed != nil {
				require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, cfg.IndexFile), signed, 0o600))
			}
			u, err := New(nil, "TEST", cfg)
			require.NoError(t, err)
			requireIntelUnavailable(t, u)
			// Ohne Quelle und ohne lokalen Ersatz muss die Sperre bestehen bleiben.
			require.Error(t, u.m.Do("TEST", u.updateCheckWorker))
			requireIntelUnavailable(t, u)
		})
	}
}

func TestLukisaOSIntelRepair(t *testing.T) {
	t.Parallel()
	cfg, signed, _ := intelFixture(t)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, cfg.IndexFile), signed, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, intelTestFile), []byte("TEST-defekt"), 0o600))
	u, err := New(nil, "TEST", cfg)
	require.NoError(t, err)
	requireIntelUnavailable(t, u)
	// Die automatische Reparatur darf dieselbe signierte Version neu installieren.
	require.NoError(t, os.WriteFile(filepath.Join(cfg.DownloadDirectory, cfg.IndexFile), signed, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(cfg.DownloadDirectory, intelTestFile), []byte("TEST-Daten"), 0o600))
	require.NoError(t, u.m.Do("TEST", u.updateCheckWorker))
	require.False(t, u.missingResources())
	f, err := u.GetFile(intelTestFile)
	require.NoError(t, err)
	require.NoError(t, CheckSHA256SumFile(f.Path(), f.SHA256))
	idx, err := u.GetIndex()
	require.NoError(t, err)
	require.Len(t, idx.Artifacts, 1)
}

func TestLukisaOSIntelChangedFile(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"GetFile", "GetFiles", "GetIndex"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg, signed, _ := intelFixture(t)
			require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, cfg.IndexFile), signed, 0o600))
			u, err := New(nil, "TEST", cfg)
			require.NoError(t, err)
			_, err = u.GetFile(intelTestFile)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, intelTestFile), []byte("TEST-fremd"), 0o600))
			switch name {
			case "GetFile":
				_, err = u.GetFile(intelTestFile)
			case "GetFiles":
				_, err = u.GetFiles()
			case "GetIndex":
				_, err = u.GetIndex()
			}
			require.Error(t, err)
			requireIntelUnavailable(t, u)
		})
	}
}

func TestLukisaOSIntelRollback(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"index.json", intelTestFile} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg, signed, _ := intelFixture(t)
			require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, cfg.IndexFile), signed, 0o600))
			u, err := New(nil, "TEST", cfg)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(cfg.DownloadDirectory, cfg.IndexFile), signed, 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(cfg.DownloadDirectory, intelTestFile), []byte("TEST-Daten"), 0o600))
			idx, err := LoadIndex(filepath.Join(cfg.DownloadDirectory, cfg.IndexFile), cfg.Platform, cfg.Verify)
			require.NoError(t, err)
			require.NoError(t, idx.VerifyArtifacts(cfg.DownloadDirectory))
			// Veränderung zwischen Downloadprüfung und Umbenennen.
			require.NoError(t, os.WriteFile(filepath.Join(cfg.DownloadDirectory, name), []byte("TEST-fremd"), 0o600))
			require.Error(t, u.upgrade(&Downloader{u: u, index: idx}, true))
			installed, err := LoadIndex(filepath.Join(cfg.Directory, cfg.IndexFile), cfg.Platform, cfg.Verify)
			require.NoError(t, err)
			require.NoError(t, installed.VerifyArtifacts(cfg.Directory))
			_, err = u.GetFile(intelTestFile)
			require.NoError(t, err)
		})
	}
}

func TestLukisaOSIntelImageScan(t *testing.T) {
	t.Parallel()
	cfg, _, _ := intelFixture(t)
	cfg.Name = configure.DefaultBinaryIndexName
	cfg.ReadOnly = true
	u, err := New(nil, "TEST", cfg)
	require.NoError(t, err)
	_, err = u.GetFile(intelTestFile)
	require.NoError(t, err)
	require.ErrorIs(t, u.ForceUpdate(), ErrReadOnlyInstallation)
}

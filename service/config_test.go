package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/safing/portmaster/service/configure"
	"github.com/safing/portmaster/service/updates"
)

func TestLukisaOSImageUpdates(t *testing.T) {
	t.Parallel()

	cfg := &ServiceConfig{BinDir: t.TempDir(), DataDir: t.TempDir()}
	require.NoError(t, cfg.Init())
	binaries, intel, err := MakeUpdateConfigs(cfg)
	require.NoError(t, err)
	require.True(t, intel.AutoCheck && intel.AutoDownload && intel.AutoApply)
	require.Equal(t, configure.DefaultIntelIndexURLs, intel.IndexURLs)
	require.False(t, intel.ReadOnly)
	require.False(t, binaries.AutoCheck || binaries.AutoDownload || binaries.AutoApply)

	// A stale upgrade marker must not restore files over the system image.
	require.NoError(t, os.MkdirAll(binaries.PurgeDirectory, 0o700))
	marker := filepath.Join(binaries.PurgeDirectory, "portmaster-upgrade-uncommitted.marker")
	require.NoError(t, os.WriteFile(marker, []byte("TEST"), 0o600))
	ui := filepath.Join(cfg.BinDir, "portmaster.zip")
	require.NoError(t, os.WriteFile(ui, []byte("TEST"), 0o600))

	// Exercise the local index path without a network request.
	require.Empty(t, binaries.IndexURLs)
	u, err := updates.New(nil, "TEST", *binaries)
	require.NoError(t, err)
	u.Configure(true, nil)
	err = u.ForceUpdate()
	require.ErrorIs(t, err, updates.ErrReadOnlyInstallation)
	require.FileExists(t, marker)
	_, err = u.GetFile("portmaster.zip")
	require.NoError(t, err)
}

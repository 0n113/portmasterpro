//go:build linux && lukisaos

package updates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLukisaOSIntelPermissions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		mode  os.FileMode
		after bool
	}{
		{"index.json", 0o755, false},
		{"base.dsdl", 0o755, false},
		{"urgent.dsdl", 0o666, false},
		{"geoipv6.mmdb", 0o755, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, _ := intelSelectionFixture(t, "alt", testIntelAllowed)
			name := filepath.Join(cfg.Directory, tc.name)
			if !tc.after {
				require.NoError(t, os.Chmod(name, tc.mode))
			}
			u, err := New(nil, "TEST", cfg)
			require.NoError(t, err)
			if tc.after {
				_, err = u.GetFile(tc.name)
				require.NoError(t, err)
				require.NoError(t, os.Chmod(name, tc.mode))
				_, err = u.GetFile(tc.name)
				require.Error(t, err)
			}
			requireIntelUnavailable(t, u)
			// Eine reine Prüfung schreibt am Altbestand keine Rechte um.
			fi, err := os.Stat(name)
			require.NoError(t, err)
			require.Equal(t, tc.mode, fi.Mode().Perm())
		})
	}
}

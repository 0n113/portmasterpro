//go:build lukisaos

package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/safing/portmaster/base/api"
	"github.com/safing/portmaster/service/network/state"
)

// The pid, mount and executable files all belong to a temporary TEST tree.
func TestLukisaOSInstalledIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, pid := range []string{"1", "101"} {
		must(os.MkdirAll(filepath.Join(dir, pid, "ns"), 0700))
	}
	app := filepath.Join(dir, "TEST-installed")
	mount := filepath.Join(dir, "1/ns/mnt")
	clientMount := filepath.Join(dir, "101/ns/mnt")
	exe := filepath.Join(dir, "101/exe")
	must(os.WriteFile(app, []byte("TEST"), 0755))
	must(os.WriteFile(mount, nil, 0600))
	must(os.Link(mount, clientMount))
	must(os.Symlink(app, exe))
	owner := uint32(os.Getuid())
	check := func(stage string, want bool) {
		t.Helper()
		if got := matchesInstalledClient(dir, 101, app, owner); got != want {
			t.Fatalf("%s: allowed = %v, want %v", stage, got, want)
		}
	}
	check("packaged app", true)
	if matchesInstalledClient(dir, 101, app, owner+1) {
		t.Fatal("wrong owner accepted")
	}
	must(os.Chmod(app, 0775))
	check("writable", false)
	must(os.Chmod(app, 0755))
	must(os.Remove(clientMount))
	check("missing namespace", false)
	must(os.WriteFile(clientMount, nil, 0600))
	check("other mount namespace", false)
	must(os.Remove(clientMount))
	must(os.Link(mount, clientMount))
	must(os.Remove(exe))
	check("exited client", false)
	other := filepath.Join(dir, "TEST-other")
	must(os.WriteFile(other, []byte("TEST"), 0755))
	must(os.Symlink(other, exe))
	check("sibling binary", false)
	must(os.Remove(exe))
	must(os.Symlink(app, exe))
	previous, err := os.Stat(app)
	must(err)
	must(os.Rename(other, app))
	if sameClientImage(filepath.Join(dir, "101"), app, previous) {
		t.Fatal("stale executable inode accepted")
	}
	check("verified replacement", true)
	must(os.Remove(app))
	check("missing installed file", false)
}

func TestLukisaOSSocketIdentity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		holders []int
		err     error
		want    bool
	}{
		{"verified", []int{101}, nil, true},
		{"shared with another verified instance", []int{101, 102}, nil, true},
		{"unverified holder", []int{101, 103}, nil, false},
		{"original holder vanished", []int{102}, nil, false},
		{"unknown holder", []int{101, -1}, nil, false},
		{"no holders", nil, nil, false},
		{"unsupported", []int{101}, state.ErrSocketHoldersUnsupported, false},
		{"incomplete", []int{101}, os.ErrPermission, false},
	} {
		_, err := verifyAPIHolders(101, tc.holders, tc.err, func(pid int) bool { return pid == 101 || pid == 102 })
		if (err == nil) != tc.want || (err != nil && !errors.Is(err, api.ErrAPIAccessDeniedMessage)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

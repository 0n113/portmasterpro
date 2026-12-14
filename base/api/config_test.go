package api

import (
	"flag"
	"testing"

	"github.com/safing/portmaster/base/config"
)

func TestLukisaOSAPIAddress(t *testing.T) {
	t.Parallel()

	// TestMain supplies a wildcard default. The API must still be local.
	if got := ListenAddress(); got != "127.0.0.1:817" {
		t.Errorf("listen address = %q", got)
	}
	for _, addr := range []string{"0.0.0.0:817", "[::]:817", "127.0.0.1:18817"} {
		values := map[string]any{CfgDefaultListenAddressKey: addr}
		if errs, _, _ := config.ValidateConfig(values); len(errs) != 1 {
			t.Errorf("configuration accepted %q", addr)
		}
		if _, err := config.NewPerspective(values); err == nil {
			t.Errorf("profile accepted %q", addr)
		}
	}
}

//nolint:paralleltest // Changes the global command-line flag.
func TestLukisaOSAPIPort(t *testing.T) {
	old := listenAddressFlag
	t.Cleanup(func() { listenAddressFlag = old })
	for _, addr := range []string{"0.0.0.0:817", "127.0.0.2:817", "[::1]:817", ":817", "127.0.0.1:0", "127.0.0.1:65536"} {
		if err := flag.Set("api-address", addr); err == nil {
			t.Errorf("command line accepted %q", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:18817", "127.0.0.1:65535"} {
		if err := flag.Set("api-address", addr); err != nil || getDefaultListenAddress() != addr {
			t.Errorf("local address %q: %v", addr, err)
		}
	}
}

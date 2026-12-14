//go:build linux && lukisaos

package netenv

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"testing"
)

//nolint:paralleltest // Ersetzt die prozessweite Portfreigabe. Kein Socket wird geöffnet.
func TestLukisaOSPortalPort(t *testing.T) {
	old := localPortReleaser
	t.Cleanup(func() { localPortReleaser = old })

	addr := &net.TCPAddr{Port: 43210}
	for _, tc := range []struct {
		name     string
		err      error
		unusable bool
	}{
		{"Erfolg", nil, false},
		{"Abbruch", context.Canceled, false},
		{"Bindefehler", os.NewSyscallError("bind", errors.New("TEST")), true},
	} {
		pending := true
		calls := 0
		localPortReleaser = func(network string, port uint16, unusable bool) {
			if network != "tcp" || int(port) != addr.Port || unusable != tc.unusable {
				t.Errorf("%s: falsche Portfreigabe", tc.name)
			}
			calls++
			pending = false
		}
		do := func(*http.Request) (*http.Response, error) {
			// Während der Pause verbraucht kein Filter die Freigabe.
			if tc.err != nil {
				return nil, tc.err
			}
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}
		resp, err := doPortalRequest(addr, &http.Request{}, do)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, tc.err) || (resp == nil) != (tc.err != nil) || pending || calls != 1 {
			t.Errorf("%s: Port bei Wiederverwendung noch freigegeben oder falsche Antwort", tc.name)
		}
	}
}

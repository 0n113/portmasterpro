//go:build linux && lukisaos

package interception

import "github.com/safing/portmaster/service/firewall/interception/nfq"

// ResetLocalFilterState verwendet dieselben Adressfamilien wie die Paketübernahme.
func ResetLocalFilterState(enter bool) error {
	return nfq.ResetLocalFilterState(enter, interceptIPv6())
}

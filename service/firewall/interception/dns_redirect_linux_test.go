package interception

import (
	"fmt"
	"slices"
	"testing"

	"github.com/safing/portmaster/service/firewall/interception/nfq"
)

func TestLukisaOSDNSRedirectRules(t *testing.T) {
	for _, tc := range []struct {
		rules        []string
		ip, endpoint string
	}{
		{v4rules, "127.0.0.17", "127.0.0.17:53"}, {v6rules, "::1", "[::1]:53"},
	} {
		mark := fmt.Sprintf("-m mark --mark %d", nfq.MarkRerouteNS)
		if !slices.Contains(tc.rules, "nat PORTMASTER-REDIRECT "+mark+" -p udp -j DNAT --to "+tc.endpoint) {
			t.Errorf("UDP redirect missing for %s", tc.endpoint)
		}
		prefix := "mangle PORTMASTER-ENFORCE " + mark + " -m conntrack --ctdir ORIGINAL --ctorigdstport 53"
		allowed := slices.Index(tc.rules, prefix+" -o lo -p udp -d "+tc.ip+" --dport 53 -j RETURN")
		denied := slices.Index(tc.rules, prefix+" -j DROP")
		if keepBootGuard && (allowed < 0 || denied != allowed+1) {
			t.Errorf("no final local-only check for %s", tc.endpoint)
		}
		if !keepBootGuard && (allowed >= 0 || denied >= 0) {
			t.Errorf("default build changed for %s", tc.endpoint)
		}
	}
}

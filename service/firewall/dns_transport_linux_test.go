package firewall

import (
	"testing"

	"github.com/safing/portmaster/service/network"
	"github.com/safing/portmaster/service/network/packet"
)

// Exercise a cached verdict as well as a fresh decision. Fake packets
// count the applied action, no resolver, socket or service is involved.
func TestLukisaOSDNSRerouteTransport(t *testing.T) {
	for _, protocol := range []packet.IPProtocol{packet.TCP, packet.UDP} {
		for _, permanent := range []bool{false, true} {
			for _, cached := range []bool{false, true} {
				pkt := newVerdictTestPacket(protocol, false)
				pkt.Info().DstPort = 53
				state := network.VerdictState{VerdictPermanent: permanent}
				verdict := network.VerdictRerouteToNameserver
				if cached {
					state.Verdict, verdict = verdict, network.VerdictUndecided
				}
				applyVerdict(pkt, verdict, state)
				if pkt.total() != 1 {
					t.Fatalf("expected one decision on %v", protocol)
				}
				if requireEnabledFilters && protocol == packet.TCP {
					if pkt.blocked.Load()+pkt.permBlocked.Load() != 1 {
						t.Errorf("TCP DNS redirected to UDP-only listener, permanent=%t cached=%t", permanent, cached)
					}
				} else if pkt.rerouted.Load() != 1 {
					t.Errorf("unexpectedly blocked %v, permanent=%t cached=%t", protocol, permanent, cached)
				}
			}
		}
	}
}

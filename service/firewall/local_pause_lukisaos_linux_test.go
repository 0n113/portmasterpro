//go:build linux && lukisaos

package firewall

import (
	"testing"

	"github.com/safing/portmaster/service/network/packet"
)

// Alle übrigen Operationen, insbesondere eine dauerhafte Freigabe, schlagen
// am nicht belegten Packet fehl. Dieser Test öffnet keinen Socket.
type pausePacket struct {
	packet.Packet
	info bool
	once int
}

func (p *pausePacket) InfoOnly() bool { return p.info }
func (p *pausePacket) Accept() error  { p.once++; return nil }

func TestLukisaOSPauseSinglePacket(t *testing.T) {
	t.Parallel()
	p := &pausePacket{}
	if applyLocalPause(p, false) || p.once != 0 {
		t.Fatal("ohne Pause freigegeben")
	}
	if !applyLocalPause(p, true) || p.once != 1 {
		t.Fatal("Einzelurteil fehlt")
	}
	if applyLocalPause(p, false) || p.once != 1 {
		t.Fatal("Freigabe nach Ablauf")
	}
	p.info = true
	if applyLocalPause(p, true) || p.once != 1 {
		t.Fatal("Metadaten als Paket gewertet")
	}
}

//go:build lukisaos

package nfq

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	ct "github.com/florianl/go-conntrack"

	"github.com/safing/portmaster/service/netenv"
)

type resetScope uint8

const (
	resetMarked resetScope = iota
	resetOnStop
	resetNonLoopback
	resetDNS
)

// DeleteMarkedAtHandover umfasst auch endgültige Freigaben des Kerns.
// Die Adressfamilien bestimmt der Aufrufer wie bei der Paketübernahme.
func DeleteMarkedAtHandover(ipv6, stopping bool) error {
	scope := resetMarked
	if stopping {
		scope = resetOnStop
	}
	return resetLocalMarks(ipv6, scope, MarkAcceptFinal, MarkAcceptAlways,
		MarkBlockAlways, MarkDropAlways, MarkRerouteNS, MarkRerouteSPN, MarkRerouteSplitTun)
}

// DeleteUnmarkedAtStart erzwingt die neue Entscheidung außer für Loopback.
func DeleteUnmarkedAtStart(ipv6 bool) error {
	return resetLocalMarks(ipv6, resetNonLoopback, 0)
}

// ResetLocalFilterState entfernt beim Eintritt in die bestätigte Pause alte
// Sperren und DNS-Umleitungen. Erlaubte Verbindungen einschließlich der
// Tunnel bleiben erhalten. Nur für ausgehendes UDP-DNS ist nach der
// Pause eine erneute NAT-Entscheidung erforderlich.
func ResetLocalFilterState(enter, ipv6 bool) error {
	if enter {
		return resetLocalMarks(ipv6, resetMarked, MarkBlockAlways, MarkDropAlways, MarkRerouteNS)
	}
	return resetLocalMarks(ipv6, resetDNS, 0)
}

var getDNSHostAddresses = netenv.GetAssignedAddresses

type dnsHostAddresses map[netip.Addr]bool

// Nur die ursprüngliche Quelle zählt. Bei weitergeleiteten Verbindungen
// kann die Antwort nach einer Adressübersetzung an den Host gehen.
func (hosts dnsHostAddresses) outbound(family ct.Family, orig *ct.IPTuple) bool {
	src, _ := netip.AddrFromSlice(*orig.Src)
	dst, _ := netip.AddrFromSlice(*orig.Dst)
	src, dst = src.Unmap(), dst.Unmap()
	return src.Is4() == (family == ct.IPv4) && hosts[src] &&
		dst.Is4() == src.Is4() && !hosts[dst] && (dst.IsGlobalUnicast() || dst.IsLinkLocalUnicast())
}

// Bei jedem Versuch die aktuellen Adressen lesen, auch nach einem
// Netzwechsel. Eine leere Menge ergibt keine lokalen Treffer.
func readDNSHostAddresses() (dnsHostAddresses, error) {
	v4, v6, err := getDNSHostAddresses()
	if err != nil {
		return nil, fmt.Errorf("nfq: lokale DNS-Quelladressen: %w", err)
	}
	hosts := make(dnsHostAddresses, len(v4)+len(v6))
	for _, ip := range slices.Concat(v4, v6) {
		addr, _ := netip.AddrFromSlice(ip)
		addr = addr.Unmap()
		if addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast() {
			hosts[addr] = true
		}
	}
	return hosts, nil
}

func resetLocalMarks(ipv6 bool, scope resetScope, marks ...uint32) error {
	var hosts dnsHostAddresses
	if scope == resetDNS {
		var err error
		hosts, err = readDNSHostAddresses()
		if err != nil {
			return err
		}
	}

	nfctLock.Lock()
	defer nfctLock.Unlock()

	// Ohne Kern entfernt der separate Rückweg nur die Regeln. Das gilt
	// auch für den Abbau nach einem Startfehler vor InitNFCT. Ein defekter
	// Handle mit ausstehender Wiederöffnung ist dagegen ein echter Auftrag.
	if scope == resetOnStop && nfct == nil && !nfctReopen {
		return nil
	}
	if _, err := nfctHandleLocked(); err != nil {
		return err
	}

	var failures []error
	for _, family := range []ct.Family{ct.IPv4, ct.IPv6} {
		if family == ct.IPv6 && !ipv6 {
			continue
		}
		for _, mark := range marks {
			if err := resetLocalMarkLocked(family, mark, scope, hosts); err != nil {
				failures = append(failures, fmt.Errorf("nfq: Conntrack-Familie %d, Marke %d: %w", family, mark, err))
			}
		}
	}
	return errors.Join(failures...)
}

// resetLocalMarkLocked setzt nfctLock voraus. Auch nach einem Fehler die
// übrigen Treffer bearbeiten, dabei den ersten Fehler pro Abfrage bewahren.
func resetLocalMarkLocked(family ct.Family, mark uint32, scope resetScope, hosts dnsHostAddresses) error {
	filter := ct.FilterAttr{Mark: make([]byte, 4), MarkMask: []byte{0xff, 0xff, 0xff, 0xff}}
	binary.BigEndian.PutUint32(filter.Mark, mark)
	entries, err := queryLocked(family, filter)
	if err != nil {
		return fmt.Errorf("Abfrage: %w", err)
	}

	var firstErr error
	for _, c := range entries {
		var actual uint32
		if c.Mark != nil {
			actual = *c.Mark
		}
		if actual != mark || (scope == resetNonLoopback && isLoopbackConnection(c)) {
			continue
		}
		if err := resetLocalEntryLocked(family, c, scope == resetDNS, hosts); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func resetLocalEntryLocked(family ct.Family, c ct.Con, dnsOnly bool, hosts dnsHostAddresses) error {
	orig := c.Origin
	if orig == nil || orig.Proto == nil || orig.Proto.Number == nil {
		return errConnectionIncomplete
	}
	p := orig.Proto
	hasPorts := *p.Number == syscall.IPPROTO_UDP || *p.Number == syscall.IPPROTO_TCP
	if dnsOnly && (*p.Number != syscall.IPPROTO_UDP || p.DstPort == nil || *p.DstPort != 53) {
		return nil
	}
	if orig.Src == nil || orig.Dst == nil {
		return errConnectionIncomplete
	}
	if dnsOnly && !hosts.outbound(family, orig) {
		return nil
	}
	if c.ID == nil || (hasPorts && (p.SrcPort == nil || p.DstPort == nil)) {
		return errConnectionIncomplete
	}
	// go-conntrack v0.4.0 kodiert bei Delete keine Conntrack-Zone.
	if (c.Zone != nil && *c.Zone != 0) || (orig.Zone != nil && *orig.Zone != 0) ||
		(c.Reply != nil && c.Reply.Zone != nil && *c.Reply.Zone != 0) {
		return errors.New("Conntrack-Zone nicht adressierbar")
	}
	// Die ID schützt vor einem zwischenzeitlich neu belegten Tupel.
	err := deleteLocked(family, ct.Con{Origin: orig, ID: c.ID})
	if errors.Is(err, syscall.ENOENT) && !isDesyncError(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("Löschen: %w", err)
	}
	return nil
}

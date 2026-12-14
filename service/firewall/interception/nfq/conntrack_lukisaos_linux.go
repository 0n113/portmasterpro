//go:build lukisaos

package nfq

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"

	ct "github.com/florianl/go-conntrack"
)

// ResetLocalFilterState entfernt beim Eintritt in die bestätigte Pause alte
// Sperren und DNS-Umleitungen. Erlaubte Verbindungen einschließlich der
// Tunnel bleiben erhalten. Nach der Pause wird nur unmarkierter DNS-Verkehr
// erneut zur NAT-Entscheidung vorgelegt.
func ResetLocalFilterState(enter, ipv6 bool) error {
	nfctLock.Lock()
	defer nfctLock.Unlock()

	if _, err := nfctHandleLocked(); err != nil {
		return err
	}

	marks := []uint32{0}
	if enter {
		marks = []uint32{MarkBlockAlways, MarkDropAlways, MarkRerouteNS}
	}
	var failures []error
	for _, family := range []ct.Family{ct.IPv4, ct.IPv6} {
		if family == ct.IPv6 && !ipv6 {
			continue
		}
		for _, mark := range marks {
			if err := resetLocalMarkLocked(family, mark); err != nil {
				failures = append(failures, fmt.Errorf("nfq: Conntrack-Familie %d, Marke %d: %w", family, mark, err))
			}
		}
	}
	return errors.Join(failures...)
}

// resetLocalMarkLocked setzt nfctLock voraus. Auch nach einem Fehler die
// übrigen Treffer bearbeiten, dabei den ersten Fehler pro Abfrage bewahren.
func resetLocalMarkLocked(family ct.Family, mark uint32) error {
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
		if actual != mark {
			continue
		}
		if err := resetLocalEntryLocked(family, c, mark == 0); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func resetLocalEntryLocked(family ct.Family, c ct.Con, dnsOnly bool) error {
	orig := c.Origin
	if orig == nil || orig.Proto == nil || orig.Proto.Number == nil {
		return errConnectionIncomplete
	}
	p := orig.Proto
	hasPorts := *p.Number == syscall.IPPROTO_UDP || *p.Number == syscall.IPPROTO_TCP
	if dnsOnly && (!hasPorts || p.DstPort == nil || *p.DstPort != 53) {
		return nil
	}
	if orig.Src == nil || orig.Dst == nil || c.ID == nil || (hasPorts && (p.SrcPort == nil || p.DstPort == nil)) {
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

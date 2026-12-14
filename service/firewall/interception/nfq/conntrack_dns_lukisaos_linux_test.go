//go:build lukisaos

package nfq

import (
	"errors"
	"net"
	"slices"
	"syscall"
	"testing"

	ct "github.com/florianl/go-conntrack"
)

func installDNSHostAddresses(t *testing.T) {
	t.Helper()
	previous := getDNSHostAddresses
	t.Cleanup(func() { getDNSHostAddresses = previous })
	getDNSHostAddresses = func() ([]net.IP, []net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.1")}, []net.IP{net.ParseIP("2001:db8::1")}, nil
	}
}

// TEST-Verbindung ohne Markenattribut, wie bei einem älteren Client.
func testDNS(id uint32, src, dst string) ct.Con {
	c := fakeCon(net.ParseIP(src), net.ParseIP(dst))
	c.ID = &id
	*c.Origin.Proto.Number = syscall.IPPROTO_UDP
	*c.Origin.Proto.DstPort = 53
	return c
}

//nolint:paralleltest // Ersetzt Adressquelle und Conntrack-Handle.
func TestResumeDNSLocalOnly(t *testing.T) {
	h := installLocalFilterHandle(t)
	for _, f := range []ct.Family{ct.IPv4, ct.IPv6} {
		host, guest, dns, loop := "192.0.2.1", "192.0.2.3", "192.0.2.2", "127.0.0.53"
		if f == ct.IPv6 {
			host, guest, dns, loop = "2001:db8::1", "2001:db8::3", "2001:db8::2", "::1"
		}
		forwarded := testDNS(15, guest, dns)
		// Nach einer Quelladressübersetzung zeigt die Antwort auf den Host.
		forwarded.Reply = testDNS(15, dns, host).Origin
		otherZone := testDNS(16, guest, dns)
		zone := uint16(7)
		otherZone.Zone = &zone
		h.rows[f] = append(h.rows[f], forwarded, otherZone, testDNS(17, guest, host),
			testDNS(18, host, loop), testDNS(19, host, host), testDNS(20, host, dns))
		other := testDNS(23, "2001:db8::1", "2001:db8::2")
		if f == ct.IPv6 {
			other = testDNS(23, "192.0.2.1", "192.0.2.2")
		}
		h.rows[f] = append(h.rows[f], other)
	}
	if err := ResetLocalFilterState(false, true); err != nil {
		t.Error(err)
	}
	for _, f := range []ct.Family{ct.IPv4, ct.IPv6} {
		if !slices.Equal(h.removed[f], []uint32{10, 20}) {
			t.Errorf("Familie %d, falsche lokale DNS-Auswahl %v", f, h.removed[f])
		}
	}
}

//nolint:paralleltest // Ersetzt Adressquelle und Conntrack-Handle.
func TestResumeDNSReaddress(t *testing.T) {
	h := installLocalFilterHandle(t)
	calls := 0
	getDNSHostAddresses = func() ([]net.IP, []net.IP, error) {
		calls++
		if calls == 1 {
			return []net.IP{net.ParseIP("192.0.2.1")}, nil, nil
		}
		return []net.IP{net.ParseIP("192.0.2.17")}, []net.IP{net.ParseIP("fe80::17")}, nil
	}
	if err := ResetLocalFilterState(false, true); err != nil {
		t.Fatal(err)
	}
	// Vorige Adresse bleibt als alter Conntrack-Eintrag sichtbar. Die neuen
	// Adressen gehören erst beim zweiten Aufruf dem lokalen Gerät.
	h.rows[ct.IPv4] = append(h.rows[ct.IPv4], testDNS(21, "192.0.2.17", "192.0.2.2"))
	h.rows[ct.IPv6] = append(h.rows[ct.IPv6], testDNS(22, "fe80::17", "fe80::2"))
	if err := ResetLocalFilterState(false, true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !slices.Equal(h.removed[ct.IPv4], []uint32{10, 21}) || !slices.Equal(h.removed[ct.IPv6], []uint32{22}) {
		t.Fatalf("Adresswechsel mit %d Abfragen und gelöschten IDs %v", calls, h.removed)
	}
}

//nolint:paralleltest // Ersetzt Adressquelle und Conntrack-Handle.
func TestResumeDNSAddressFailure(t *testing.T) {
	h := installLocalFilterHandle(t)
	getDNSHostAddresses = func() ([]net.IP, []net.IP, error) { return []net.IP{net.ParseIP("192.0.2.1")}, nil, errFakeOther }
	if err := ResetLocalFilterState(false, true); !errors.Is(err, errFakeOther) || len(h.removed) != 0 {
		t.Fatalf("Adressfehler %v, entfernte IDs %v", err, h.removed)
	}
	getDNSHostAddresses = func() ([]net.IP, []net.IP, error) { return nil, nil, nil }
	if err := ResetLocalFilterState(false, true); err != nil || len(h.removed) != 0 {
		t.Fatalf("ohne zugewiesene Adresse %v, entfernte IDs %v", err, h.removed)
	}
}

//nolint:paralleltest // Ersetzt Adressquelle und Conntrack-Handle.
func TestResumeDNSLocalZone(t *testing.T) {
	h := installLocalFilterHandle(t)
	zone := uint16(7)
	h.rows[ct.IPv4][9].Zone = &zone
	if err := ResetLocalFilterState(false, true); err == nil || len(h.removed[ct.IPv4]) != 0 || !slices.Equal(h.removed[ct.IPv6], []uint32{10}) {
		t.Fatalf("lokale Zone %v, entfernte IDs %v", err, h.removed)
	}
	h.rows[ct.IPv4][9].Zone = nil
	if err := ResetLocalFilterState(false, false); err != nil || !slices.Equal(h.removed[ct.IPv4], []uint32{10}) || len(h.marks[ct.IPv6]) != 1 {
		t.Fatalf("Wiederholung ohne IPv6 %v, entfernte IDs %v", err, h.removed)
	}
}

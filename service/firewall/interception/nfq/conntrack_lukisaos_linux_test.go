//go:build lukisaos

package nfq

import (
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"syscall"
	"testing"

	ct "github.com/florianl/go-conntrack"
)

// Die TEST-Attrappe liefert absichtlich auch fremde Marken zurück.
type localFilterHandle struct {
	fakeHandle
	t       *testing.T
	rows    map[ct.Family][]ct.Con
	marks   map[ct.Family][]uint32
	removed map[ct.Family][]uint32
}

func (h *localFilterHandle) Query(table ct.Table, family ct.Family, filter ct.FilterAttr) ([]ct.Con, error) {
	if table != ct.Conntrack || len(filter.Mark) != 4 || len(filter.MarkMask) != 4 || binary.BigEndian.Uint32(filter.MarkMask) != 0xffffffff {
		h.t.Fatalf("ungültiger Abfragefilter: %v, %v", table, filter)
	}
	h.marks[family] = append(h.marks[family], binary.BigEndian.Uint32(filter.Mark))
	return h.rows[family], nil
}

func (h *localFilterHandle) Delete(table ct.Table, family ct.Family, c ct.Con) error {
	if table != ct.Conntrack || c.Origin == nil || c.ID == nil {
		h.t.Fatal("Löschung ohne Ursprungstupel und ID")
	}
	h.removed[family] = append(h.removed[family], *c.ID)
	return h.deleteErr
}

func installLocalFilterHandle(t *testing.T) *localFilterHandle {
	t.Helper()
	installDNSHostAddresses(t)
	h := &localFilterHandle{
		t:       t,
		rows:    make(map[ct.Family][]ct.Con),
		marks:   make(map[ct.Family][]uint32),
		removed: make(map[ct.Family][]uint32),
	}
	for _, family := range []ct.Family{ct.IPv4, ct.IPv6} {
		src, dst := net.ParseIP("192.0.2.1").To4(), net.ParseIP("192.0.2.2").To4()
		if family == ct.IPv6 {
			src, dst = net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")
		}
		add := func(id, mark uint32, proto uint8, srcPort, dstPort uint16) {
			c := fakeCon(src, dst)
			c.ID, c.Mark = &id, &mark
			c.Origin.Proto = &ct.ProtoTuple{Number: &proto, SrcPort: &srcPort, DstPort: &dstPort}
			h.rows[family] = append(h.rows[family], c)
		}
		add(1, MarkBlockAlways, syscall.IPPROTO_TCP, 40001, 443)
		add(2, MarkDropAlways, syscall.IPPROTO_UDP, 40002, 443)
		add(3, MarkRerouteNS, syscall.IPPROTO_UDP, 40003, 53)
		add(4, MarkAcceptAlways, syscall.IPPROTO_UDP, 40004, 53)
		add(5, MarkRerouteSPN, syscall.IPPROTO_TCP, 40005, 443)
		add(6, MarkRerouteSplitTun, syscall.IPPROTO_TCP, 40006, 443)
		add(7, 0xabcd0000|MarkBlockAlways, syscall.IPPROTO_UDP, 40007, 53)
		add(8, MarkBlock, syscall.IPPROTO_TCP, 40008, 443)
		add(9, MarkDrop, syscall.IPPROTO_TCP, 40009, 443)
		add(10, 0, syscall.IPPROTO_UDP, 40010, 53)
		add(11, 0, syscall.IPPROTO_TCP, 40011, 53)
		h.rows[family][10].Mark = nil // Fehlendes Markenattribut entspricht Marke null.
		add(12, 0, syscall.IPPROTO_UDP, 53, 40012)
		add(13, 0, syscall.IPPROTO_SCTP, 40013, 53)
		add(14, 0, syscall.IPPROTO_TCP, 40014, 443)
	}
	installFakeConntrack(t, h)
	return h
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestResetLocalFilterStateSelection(t *testing.T) {
	for _, tc := range []struct {
		name           string
		enter          bool
		marks, removed []uint32
	}{
		{"Beginn", true, []uint32{MarkBlockAlways, MarkDropAlways, MarkRerouteNS}, []uint32{1, 2, 3}},
		{"Ende", false, []uint32{0}, []uint32{10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := installLocalFilterHandle(t)
			if err := ResetLocalFilterState(tc.enter, true); err != nil {
				t.Fatal(err)
			}
			for _, family := range []ct.Family{ct.IPv4, ct.IPv6} {
				slices.Sort(h.marks[family])
				slices.Sort(h.removed[family])
				if !slices.Equal(h.marks[family], tc.marks) || !slices.Equal(h.removed[family], tc.removed) {
					t.Errorf("Familie %d: abgefragte Marken %v, gelöschte IDs %v", family, h.marks[family], h.removed[family])
				}
			}
		})
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestResetLocalFilterStateErrors(t *testing.T) {
	installDNSHostAddresses(t)
	installFakeConntrack(t, nil)
	if err := ResetLocalFilterState(true, true); !errors.Is(err, errNFCTNotInitialized) {
		t.Fatalf("fehlender Handle: %v", err)
	}
	installFakeConntrack(t, &fakeHandle{queryErr: errFakeOther})
	if err := ResetLocalFilterState(false, true); !errors.Is(err, errFakeOther) {
		t.Fatalf("Abfragefehler verschluckt: %v", err)
	}
	h := installLocalFilterHandle(t)
	h.deleteErr = syscall.EPERM
	if err := ResetLocalFilterState(true, true); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("Löschfehler verschluckt: %v", err)
	}
	h.deleteErr = errFakeENOENT
	if err := ResetLocalFilterState(false, true); err != nil {
		t.Fatalf("bereits abgelaufen: %v", err)
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestResetLocalFilterStateRetry(t *testing.T) {
	h := installLocalFilterHandle(t)
	broken := &fakeHandle{queryErr: errFakeENOBUFS}
	opener := installFakeConntrack(t, broken, h)
	if err := ResetLocalFilterState(false, true); err != nil {
		t.Fatal(err)
	}
	if !broken.isClosed() || opener.count() != 1 || len(h.removed[ct.IPv4]) != 1 || len(h.removed[ct.IPv6]) != 1 {
		t.Fatal("Abfrage nach Handle-Wechsel unvollständig")
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestResetLocalFilterStateUnsafeTuple(t *testing.T) {
	h := installLocalFilterHandle(t)
	zone := uint16(4)
	h.rows[ct.IPv4][0].Origin = nil
	h.rows[ct.IPv6][1].Zone = &zone
	h.rows[ct.IPv6][2].ID = nil
	if err := ResetLocalFilterState(true, true); err == nil {
		t.Fatal("unvollständige Rücknahme muss gemeldet werden")
	}
	if !slices.Equal(h.removed[ct.IPv4], []uint32{2, 3}) || !slices.Equal(h.removed[ct.IPv6], []uint32{1}) {
		t.Fatalf("falsche Teilauswahl bei nicht adressierbaren Einträgen: %v", h.removed)
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestResetLocalFilterStateIPv4Only(t *testing.T) {
	h := installLocalFilterHandle(t)
	if err := ResetLocalFilterState(true, false); err != nil {
		t.Fatal(err)
	}
	if len(h.marks[ct.IPv4]) != 3 || len(h.marks[ct.IPv6]) != 0 || len(h.removed[ct.IPv6]) != 0 {
		t.Fatal("IPv6 im ausdrücklich deaktivierten Zustand angefragt")
	}
}

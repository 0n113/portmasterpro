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

// Die TEST-Abfrage liefert auch andere Marken und eine lokale Verbindung.
func handoverHandle(t *testing.T) *localFilterHandle {
	t.Helper()
	h := installLocalFilterHandle(t)
	for _, family := range []ct.Family{ct.IPv4, ct.IPv6} {
		src := net.ParseIP("192.0.2.3").To4()
		dst := net.ParseIP("192.0.2.4").To4()
		loop := net.ParseIP("127.0.0.1").To4()
		if family == ct.IPv6 {
			src = net.ParseIP("2001:db8::3")
			dst = net.ParseIP("2001:db8::4")
			loop = net.ParseIP("::1")
		}
		finalID, localID, mark := uint32(15), uint32(16), uint32(MarkAcceptFinal)
		final, local := fakeCon(src, dst), fakeCon(src, loop)
		final.ID, final.Mark, local.ID = &finalID, &mark, &localID
		h.rows[family] = append(h.rows[family], final, local)
	}
	return h
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestHandoverMarked(t *testing.T) {
	for _, stopping := range []bool{false, true} {
		h := handoverHandle(t)
		if err := DeleteMarkedAtHandover(true, stopping); err != nil {
			t.Fatal(err)
		}
		for _, family := range []ct.Family{ct.IPv4, ct.IPv6} {
			slices.Sort(h.removed[family])
			if len(h.marks[family]) != 7 || !slices.Contains(h.marks[family], MarkAcceptFinal) ||
				!slices.Equal(h.removed[family], []uint32{1, 2, 3, 4, 5, 6, 15}) {
				t.Errorf("Stopp %t, Familie %d: Marken %v, entfernte IDs %v", stopping, family, h.marks[family], h.removed[family])
			}
		}
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestHandoverUnmarked(t *testing.T) {
	h := handoverHandle(t)
	if err := DeleteUnmarkedAtStart(true); err != nil {
		t.Fatal(err)
	}
	for _, family := range []ct.Family{ct.IPv4, ct.IPv6} {
		if !slices.Equal(h.marks[family], []uint32{0}) || !slices.Equal(h.removed[family], []uint32{10, 11, 12, 13, 14}) {
			t.Errorf("Familie %d: Marken %v, entfernte IDs %v", family, h.marks[family], h.removed[family])
		}
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestHandoverDisabledIPv6(t *testing.T) {
	h := handoverHandle(t)
	if err := DeleteMarkedAtHandover(false, false); err != nil {
		t.Fatal(err)
	}
	if err := DeleteUnmarkedAtStart(false); err != nil {
		t.Fatal(err)
	}
	if len(h.marks[ct.IPv6]) > 0 || len(h.marks[ct.IPv4]) != 8 {
		t.Errorf("falsche Familienauswahl: %v", h.marks)
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestHandoverFailures(t *testing.T) {
	for name, fn := range map[string]func() error{
		"Start":      func() error { return DeleteMarkedAtHandover(true, false) },
		"Stopp":      func() error { return DeleteMarkedAtHandover(true, true) },
		"Unmarkiert": func() error { return DeleteUnmarkedAtStart(true) },
	} {
		t.Run(name, func(t *testing.T) {
			installFakeConntrack(t, &fakeHandle{queryErr: errFakeOther})
			if !errors.Is(fn(), errFakeOther) {
				t.Error("Abfragefehler verschluckt")
			}
			h := handoverHandle(t)
			h.deleteErr = syscall.EPERM
			if !errors.Is(fn(), syscall.EPERM) || len(h.removed[ct.IPv6]) == 0 {
				t.Error("Löschfehler verschluckt oder zweite Familie ausgelassen")
			}
			h.deleteErr = errFakeENOENT
			if err := fn(); err != nil {
				t.Fatalf("abgelaufener Eintrag: %v", err)
			}
		})
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestHandoverNoHandle(t *testing.T) {
	opener := installFakeConntrack(t, nil)
	if err := DeleteMarkedAtHandover(true, true); err != nil || opener.count() != 0 {
		t.Fatalf("Wiederherstellung ohne Kern: %v, Öffnungen %d", err, opener.count())
	}
	if !errors.Is(DeleteMarkedAtHandover(true, false), errNFCTNotInitialized) ||
		!errors.Is(DeleteUnmarkedAtStart(true), errNFCTNotInitialized) {
		t.Fatal("Kernstart ohne Handle muss scheitern")
	}
}

//nolint:paralleltest // Ersetzt den gemeinsamen Conntrack-Handle.
func TestHandoverReopenFailure(t *testing.T) {
	h := &fakeHandle{queryErr: errFakeENOBUFS}
	opener := installFakeConntrack(t, h, nil)
	if err := DeleteMarkedAtHandover(true, true); !errors.Is(err, errFakeOpenFailed) || !h.isClosed() || opener.count() == 0 {
		t.Fatalf("Fehlgeschlagene Wiederöffnung beim Stopp: %v, Öffnungen %d", err, opener.count())
	}
}

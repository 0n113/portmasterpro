//go:build linux && lukisaos

package nameserver

import (
	"context"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/safing/portmaster/service/nameserver/nsutil"
	"github.com/safing/portmaster/service/resolver"
)

func TestLukisaOSPauseDNS(t *testing.T) {
	t.Parallel()
	setupHandleRequestTest(t)
	req := new(dns.Msg)
	req.SetQuestion("TEST.invalid.", dns.TypeA)
	a := &dns.A{Hdr: dns.RR_Header{Name: "test.invalid.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetDo()
	cache := &resolver.RRCache{Domain: a.Hdr.Name, Answer: []dns.RR{a}, Ns: []dns.RR{a}, Extra: []dns.RR{a, opt}}
	for _, tc := range []struct {
		name    string
		active  bool
		changes uint64
		permit  bool
	}{
		{"unverändert", true, 0, true},
		{"Frist abgelaufen", false, 0, false},
		{"Pause – Ein – Pause", true, 2, false},
		{"Pause – Aus", true, 1, false},
	} {
		generation := uint64(42)
		active := true
		pause := observePause(func() bool { return active }, func() uint64 { return generation })
		if !pause.valid() {
			t.Fatal("Pause bei Anfragestart nicht erkannt")
		}
		active = tc.active
		generation += tc.changes
		var sent *dns.Msg
		reply := func(r nsutil.Responder, _ ...nsutil.RRProvider) error {
			sent = r.ReplyWithDNS(context.Background(), req)
			return nil
		}
		if err := replyDuringPause(reply, cache, "TEST.invalid.", true, pause); err != nil || sent == nil {
			t.Fatalf("fehlende Antwort: %v", err)
		}
		if !tc.permit {
			if sent.Rcode != dns.RcodeServerFailure || len(sent.Answer) != 0 {
				t.Errorf("%s: unbewertete Antwort in Generation %d", tc.name, generation)
			}
			continue
		}
		if sent.Rcode != dns.RcodeSuccess || len(sent.Answer) != 1 || sent.Answer[0].Header().Name != "TEST.invalid." {
			t.Fatal("fehlende oder falsche Antwort während der Pause")
		}
		if sent.Answer[0].Header().Ttl != 0 || sent.Ns[0].Header().Ttl != 0 || sent.Extra[0].Header().Ttl != 0 || !sent.Extra[1].(*dns.OPT).Do() {
			t.Fatal("Cachefrist oder Protokollbits verändert")
		}
		if a.Hdr.Ttl != 60 || a.Hdr.Name != "test.invalid." {
			t.Fatal("Resolverdaten wurden überschrieben")
		}
	}
}

func TestLukisaOSPauseDNSWechselBeiAbfrage(t *testing.T) {
	t.Parallel()
	generation := uint64(42)
	pause := observePause(func() bool {
		generation += 2
		return true
	}, func() uint64 { return generation })
	if pause.valid() {
		t.Fatal("Wechsel während der ersten Pausenabfrage übersehen")
	}
}

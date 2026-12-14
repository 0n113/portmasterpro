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
	for _, active := range []bool{true, false} {
		var sent *dns.Msg
		reply := func(r nsutil.Responder, _ ...nsutil.RRProvider) error {
			sent = r.ReplyWithDNS(context.Background(), req)
			return nil
		}
		if err := replyDuringPause(reply, cache, "TEST.invalid.", true, func() bool { return active }); err != nil || sent == nil {
			t.Fatalf("fehlende Antwort: %v", err)
		}
		if !active {
			if sent.Rcode != dns.RcodeServerFailure || len(sent.Answer) != 0 {
				t.Fatal("unbewertete Antwort nach Ablauf")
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

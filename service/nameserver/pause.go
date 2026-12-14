package nameserver

import (
	"github.com/miekg/dns"
	"github.com/safing/portmaster/service/nameserver/nsutil"
	"github.com/safing/portmaster/service/resolver"
)

// Nur für während der Pause gestartete Anfragen. Bereits beantwortete
// Anfragen lassen sich nicht zurückrufen. Den Client deshalb anweisen,
// diese Antwort nicht über den aktuellen Gebrauch hinaus aufzubewahren.
func replyDuringPause(
	reply func(nsutil.Responder, ...nsutil.RRProvider) error,
	cache *resolver.RRCache, original string, restoreName bool, active func() bool,
) error {
	msg := (&dns.Msg{Answer: cache.Answer, Ns: cache.Ns, Extra: cache.Extra}).Copy()
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				h.Ttl = 0
			}
		}
	}
	result := cache.ShallowCopy()
	result.Answer, result.Ns, result.Extra = msg.Answer, msg.Ns, msg.Extra
	if restoreName {
		result.ReplaceAnswerNames(original)
	}
	if !active() {
		// Während der Auflösung wurde wieder eingeschaltet. Eine neue Anfrage
		// durchläuft den vollständigen Filter einschließlich der Anfrageprüfung.
		return reply(nsutil.ServerFailure("Filterzustand während der Auflösung geändert"))
	}
	return reply(result)
}

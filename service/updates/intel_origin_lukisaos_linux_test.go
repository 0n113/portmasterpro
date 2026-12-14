//go:build linux && lukisaos

package updates

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type intelOriginProbe struct {
	calls    int
	location string
}

func (p *intelOriginProbe) RoundTrip(r *http.Request) (*http.Response, error) {
	p.calls++
	res := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("TEST")), Request: r}
	if p.location != "" && p.calls == 1 {
		res.StatusCode = http.StatusFound
		res.Header.Set("Location", p.location)
	}
	return res, nil
}

func TestLukisaOSIntelOrigin(t *testing.T) {
	t.Parallel()
	const origin = "https://updates.safing.io"
	const index = origin + "/intel.v3.json"
	const list = origin + "/all/intel/lists/TEST.dsdl"
	for _, tc := range []struct {
		name, url, redirect string
		ok                  bool
		calls               int
	}{
		{"Index", index, "", true, 1},
		{"Filterliste", list, "", true, 1},
		{"Metadaten", origin + "/all/intel/lists/index_v2026-01-01.dsd", "", true, 1},
		{"GeoIP", origin + "/all/intel/geoip/TEST.mmdb.gz", "", true, 1},
		{"FremderIndex", "https://TEST.invalid/intel.v3.json", "", false, 0},
		{"FremdeListe", "https://TEST.invalid/all/intel/lists/TEST.dsdl", "", false, 0},
		{"AndererPort", origin + ":444/intel.v3.json", "", false, 0},
		{"Klartext", "http://updates.safing.io/intel.v3.json", "", false, 0},
		{"Benutzer", "https://TEST@updates.safing.io/intel.v3.json", "", false, 0},
		{"Abfrage", index + "?TEST", "", false, 0},
		{"FremderPfad", origin + "/all/intel/news.yaml", "", false, 0},
		{"Pfadwechsel", origin + "/all/intel/lists/../TEST.dsdl", "", false, 0},
		{"FremdeWeiterleitung", list, "https://TEST.invalid/TEST.dsdl", false, 1},
		{"LokaleWeiterleitung", index, "/anderer-Index", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := NewDownloader(&Updater{verifiedIntel: true}, nil)
			transport := &intelOriginProbe{location: tc.redirect}
			d.httpClient.Transport = transport
			data, err := d.downloadOnce(t.Context(), tc.url)
			if (err == nil) != tc.ok || transport.calls != tc.calls || (tc.ok && string(data) != "TEST") {
				t.Errorf("Erfolg %v, %d Transportaufrufe, erwartet %v und %d", err == nil, transport.calls, tc.ok, tc.calls)
			}
		})
	}
}

func TestLukisaOSIntelOrdinaryDownload(t *testing.T) {
	t.Parallel()
	d := NewDownloader(&Updater{}, nil)
	transport := &intelOriginProbe{location: "https://TEST.invalid/TEST"}
	d.httpClient.Transport = transport
	data, err := d.downloadOnce(t.Context(), "https://TEST.invalid/TEST-Index")
	if err != nil || string(data) != "TEST" || transport.calls != 2 {
		t.Fatal("unerwartete Einschränkung anderer Downloads")
	}
}

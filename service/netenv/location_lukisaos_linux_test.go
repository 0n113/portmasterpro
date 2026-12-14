//go:build linux && lukisaos

package netenv

import (
	"errors"
	"net"
	"testing"

	"golang.org/x/net/icmp"

	"github.com/safing/portmaster/base/api"
	"github.com/safing/portmaster/service/intel/geoip"
	"github.com/safing/portmaster/service/network/packet"
)

//nolint:paralleltest // Ersetzt Schnittstellen und Socket-Aufruf durch Attrappen.
func TestLukisaOSLocation(t *testing.T) {
	oldInterfaces, oldListen := locationInterfaces, locationListenICMP
	oldLocations, oldFlag := locations, locationNetworkChangedFlag
	oldTarget, oldDisabled := locationTestingIPv4Addr, disableNetworkDerivedLocation.Load()
	t.Cleanup(func() {
		locationInterfaces, locationListenICMP = oldInterfaces, oldListen
		locations, locationNetworkChangedFlag = oldLocations, oldFlag
		locationTestingIPv4Addr = oldTarget
		DisableNetworkDerivedLocation(oldDisabled)
	})

	locationListenICMP = func(string, string) (*icmp.PacketConn, error) {
		t.Error("TEST unerwarteter ICMP-Aufruf")
		return nil, errors.New("TEST")
	}
	locationInterfaces = func(*DeviceLocations) (bool, bool) { return false, false }
	locationTestingIPv4Addr = nil
	if err := prepLocation(); err != nil || locationTestingIPv4Addr != nil {
		t.Error("TEST externes Prüfziel vorbereitet")
	}

	// Ein früherer VPN-Zustand darf die Probe nach dem Abschalten nicht freigeben.
	DisableNetworkDerivedLocation(true)
	DisableNetworkDerivedLocation(false)
	locationNetworkChangedFlag = GetNetworkChangedFlag()
	locs, ok := GetInternetLocation()
	if !ok || locs.BestV4() == nil || locs.BestV4().Source != SourceTimezone {
		t.Fatal("TEST Zeitzonen-Rückfall fehlt")
	}
	if _, err := getLocationFromTraceroute(&DeviceLocations{}); err == nil {
		t.Error("TEST direkte Standortprobe zugelassen")
	}

	// Nur registrierte Funktionen aufrufen, ohne Server oder HTTP-Verbindung.
	if _, err := api.GetEndpointByPath("network/location"); err != nil {
		if err := registerAPIEndpoints(); err != nil {
			t.Fatal(err)
		}
	}
	if probe, err := api.GetEndpointByPath("network/location/traceroute"); err == nil {
		t.Error("TEST Traceroute als Leseendpunkt registriert")
		_, _ = probe.StructFunc(nil)
	}
	endpoint, err := api.GetEndpointByPath("network/location")
	if err != nil {
		t.Fatal(err)
	}
	locationNetworkChangedFlag = GetNetworkChangedFlag()
	result, err := endpoint.StructFunc(nil)
	local, ok := result.(*DeviceLocations)
	if err != nil || !ok || local.BestV4() == nil || local.BestV4().Source != SourceTimezone {
		t.Fatal("TEST lokaler Leseendpunkt ohne Rückfall")
	}

	// Nach einem Netzwechsel hat die vorhandene lokale Information Vorrang.
	ip := net.IPv4(192, 0, 2, 1)
	locationInterfaces = func(dls *DeviceLocations) (bool, bool) {
		dls.AddLocation(&DeviceLocation{IP: ip, IPVersion: packet.IPv4, Source: SourceInterface,
			SourceAccuracy: SourceInterface.Accuracy(), Location: &geoip.Location{}})
		return true, false
	}
	locationNetworkChangedFlag = GetNetworkChangedFlag()
	if got, err := GetApproximateInternetLocation(); err != nil || !got.Equal(ip) {
		t.Fatal("TEST lokale Schnittstelle verloren")
	}
	locationInterfaces = func(*DeviceLocations) (bool, bool) {
		t.Fatal("TEST Zwischenspeicher ignoriert")
		return false, false
	}
	if got, err := GetApproximateInternetLocation(); err != nil || !got.Equal(ip) {
		t.Fatal("TEST zwischengespeicherter Standort fehlt")
	}
}

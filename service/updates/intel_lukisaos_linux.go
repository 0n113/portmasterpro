//go:build linux && lukisaos

package updates

import "github.com/safing/portmaster/service/configure"

// Nur der Intel-Bestand braucht den signierten Index. Für die Dateien
// des schreibgeschützten Systemabbilds bleibt die lokale Erfassung möglich.
func requireVerifiedIntel(cfg *Config) bool {
	if cfg.Name != configure.DefaultIntelIndexName {
		return false
	}
	if cfg.Verify == nil {
		cfg.Verify = configure.IntelSigningTrustStore
	}
	return true
}

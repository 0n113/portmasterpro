//go:build linux && lukisaos

package firewall

import (
	"sync"
	"testing"

	"github.com/safing/portmaster/base/config"
)

var newFilterTestConfig = sync.OnceValues(func() (*config.Config, error) {
	return config.New(nil)
})

//nolint:paralleltest // Die Konfiguration und die Freigabestufe gelten für den Prozess.
func TestLukisaOSFilterSettings(t *testing.T) {
	if _, err := newFilterTestConfig(); err != nil {
		t.Fatal(err)
	}
	if err := registerConfig(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { config.ReplaceConfig(nil) })

	for _, level := range []string{config.ReleaseLevelNameStable, config.ReleaseLevelNameBeta, config.ReleaseLevelNameExperimental} {
		values := map[string]any{
			"core/releaseLevel":         level,
			CfgOptionEnableFilterKey:    false,
			CfgOptionFilterForwardedKey: false,
		}
		if errs, _ := config.ReplaceConfig(values); len(errs) != 2 || !filterEnabled() || !filterForwarded() {
			t.Errorf("%s: Abschaltung durch alten Konfigurationsstand möglich", level)
		}
		for _, key := range []string{CfgOptionEnableFilterKey, CfgOptionFilterForwardedKey} {
			if err := config.SetConfigOption(key, false); err == nil {
				t.Errorf("%s: Abschaltung über %s angenommen", level, key)
			}
			if err := config.SetDefaultConfigOption(key, false); err == nil {
				t.Errorf("%s: Abschaltung als Vorgabe für %s angenommen", level, key)
			}
			if _, err := config.NewPerspective(map[string]any{key: false}); err == nil {
				t.Errorf("%s: Abschaltung im Profil für %s angenommen", level, key)
			}
			values[key] = true
		}
		if !filterEnabled() || !filterForwarded() {
			t.Errorf("%s: Filter nach Änderungsversuch aus", level)
		}
		if errs, _ := config.ReplaceConfig(values); len(errs) != 0 || !filterEnabled() || !filterForwarded() {
			t.Errorf("%s: gültige Einstellungen abgelehnt", level)
		}
	}
}

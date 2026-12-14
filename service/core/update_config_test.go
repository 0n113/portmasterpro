package core

import (
	"testing"

	"github.com/safing/portmaster/base/config"
)

// Software comes from the system image. Filter lists and GeoIP remain enabled.
func TestSoftwareUpdatesDefaultOff(t *testing.T) {
	t.Parallel()

	err := registerUpdateConfig()
	if err != nil {
		t.Fatalf("registerUpdateConfig: %v", err)
	}

	opt, err := config.GetOption(enableSoftwareUpdatesKey)
	if err != nil {
		t.Fatalf("option %q not registered: %v", enableSoftwareUpdatesKey, err)
	}
	if v, ok := opt.DefaultValue.(bool); !ok || v {
		t.Fatalf("%q default = %v, want false", enableSoftwareUpdatesKey, opt.DefaultValue)
	}

	intel, err := config.GetOption(enableIntelUpdatesKey)
	if err != nil {
		t.Fatalf("option %q not registered: %v", enableIntelUpdatesKey, err)
	}
	if v, ok := intel.DefaultValue.(bool); !ok || !v {
		t.Fatalf("%q default = %v, want true (filter lists and geoip stay updated)", enableIntelUpdatesKey, intel.DefaultValue)
	}
}

func TestLukisaOSUpdateSettings(t *testing.T) {
	t.Parallel()

	if err := registerUpdateConfig(); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{enableSoftwareUpdatesKey: true}
	if errs, _, _ := config.ValidateConfig(values); len(errs) != 1 {
		t.Error("configuration enabled software updates")
	}
	if _, err := config.NewPerspective(values); err == nil {
		t.Error("profile enabled software updates")
	}
	values[enableSoftwareUpdatesKey] = false
	values[enableIntelUpdatesKey] = true
	if errs, _, _ := config.ValidateConfig(values); len(errs) != 0 {
		t.Errorf("valid update settings rejected: %v", errs)
	}
}

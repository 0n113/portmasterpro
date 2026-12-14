package api

import (
	"errors"
	"flag"
	"net/netip"
	"regexp"

	"github.com/safing/portmaster/base/config"
)

// Config Keys.
const (
	CfgDefaultListenAddressKey = "core/listenAddress"
	CfgAPIKeys                 = "core/apiKeys"
)

var (
	listenAddressFlag    string
	listenAddress        string
	defaultListenAddress = "127.0.0.1:817"

	configuredAPIKeys config.StringArrayOption

	devMode config.BoolOption
)

func init() {
	flag.Func("api-address", "set local API address (127.0.0.1:port)", func(address string) error {
		if !isLocalAPIAddress(address) {
			return errors.New("expected 127.0.0.1:port with port 1-65535")
		}
		listenAddressFlag = address
		return nil
	})
}

func isLocalAPIAddress(address string) bool {
	addr, err := netip.ParseAddrPort(address)
	return err == nil && addr.Port() != 0 && addr.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

// ListenAddress is shared by the HTTP server and firewall authentication.
func ListenAddress() string {
	return listenAddress
}

func getDefaultListenAddress() string {
	// check if overridden
	if listenAddressFlag != "" {
		return listenAddressFlag
	}
	// return internal default
	return defaultListenAddress
}

func registerConfig() error {
	// Freeze the address before loading settings or profiles.
	listenAddress = getDefaultListenAddress()
	err := config.Register(&config.Option{
		Name:            "API Listen Address",
		Key:             CfgDefaultListenAddressKey,
		Description:     "The local API address is fixed at startup.",
		OptType:         config.OptTypeString,
		ExpertiseLevel:  config.ExpertiseLevelDeveloper,
		ReleaseLevel:    config.ReleaseLevelStable,
		DefaultValue:    listenAddress,
		ValidationRegex: "^" + regexp.QuoteMeta(listenAddress) + "$",
		RequiresRestart: true,
		Annotations: config.Annotations{
			config.DisplayOrderAnnotation: 513,
			config.CategoryAnnotation:     "Development",
		},
	})
	if err != nil {
		return err
	}

	err = config.Register(&config.Option{
		Name:           "API Keys",
		Key:            CfgAPIKeys,
		Description:    "Define API keys for privileged access to the API. Every entry is a separate API key with respective permissions. Format is `<key>?read=<perm>&write=<perm>`. Permissions are `anyone`, `user` and `admin`, and may be omitted.",
		Sensitive:      true,
		OptType:        config.OptTypeStringArray,
		ExpertiseLevel: config.ExpertiseLevelDeveloper,
		ReleaseLevel:   config.ReleaseLevelStable,
		DefaultValue:   []string{},
		Annotations: config.Annotations{
			config.DisplayOrderAnnotation: 514,
			config.CategoryAnnotation:     "Development",
		},
	})
	if err != nil {
		return err
	}
	configuredAPIKeys = config.GetAsStringArray(CfgAPIKeys, []string{})

	devMode = config.Concurrent.GetAsBool(config.CfgDevModeKey, false)

	return nil
}

// SetDefaultAPIListenAddress accepts only local defaults.
func SetDefaultAPIListenAddress(address string) {
	if isLocalAPIAddress(address) {
		defaultListenAddress = address
	}
}

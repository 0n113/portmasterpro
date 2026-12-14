//go:build !linux || !lukisaos

package updates

func requireVerifiedIntel(*Config) bool { return false }

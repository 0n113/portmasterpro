//go:build !linux || !lukisaos

package firewall

// Only the lukisaOS build uses the installed-client policy.
func installedAPIClient(int) bool { return false }

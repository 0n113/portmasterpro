//go:build linux && lukisaos

package service

import "github.com/safing/portmaster/service/firewall/interception"

// ResetLocalFilterState verbindet die Steuerung mit der aktiven Paketübernahme.
func (*Instance) ResetLocalFilterState(enter bool) error {
	return interception.ResetLocalFilterState(enter)
}

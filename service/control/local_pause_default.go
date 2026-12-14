//go:build !linux || !lukisaos

package control

import "time"

const localPause = false

func beginLocalPause(time.Duration) error { return nil }
func (*Control) endLocalPause()           {}

// LocalPauseActive wird nur von der Linux-Variante für lukisaOS verwendet.
func LocalPauseActive() bool { return false }

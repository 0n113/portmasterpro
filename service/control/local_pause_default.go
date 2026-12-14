//go:build !linux || !lukisaos

package control

import "time"

const localPause = false

type filterInstance interface{}

func (*Control) beginLocalPause(time.Duration, func() bool) error { return nil }
func (*Control) resumeLocalFilter() error                         { return nil }
func (*Control) endLocalPause()                                   {}

// LocalPauseActive wird nur von der Linux-Variante für lukisaOS verwendet.
func LocalPauseActive() bool { return false }

// BeginPacketVerdict und EndPacketVerdict benötigen hier keine Koordination.
func BeginPacketVerdict() {}
func EndPacketVerdict()   {}

// LocalFilterGeneration bleibt ohne lokale Umschaltung konstant.
func LocalFilterGeneration() uint64 { return 0 }

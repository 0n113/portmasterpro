//go:build !linux || !lukisaos

package control

type pauseAuthorization struct{}

func (c *Control) startPauseAuthorization() {}
func (c *Control) stopPauseAuthorization()  {}

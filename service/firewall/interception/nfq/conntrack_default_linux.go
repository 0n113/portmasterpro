//go:build !lukisaos

package nfq

// DeleteMarkedAtHandover behält im Standardbau die bisherige Auswahl bei.
func DeleteMarkedAtHandover(_, _ bool) error {
	return DeleteAllMarkedConnection()
}

// DeleteUnmarkedAtStart behält im Standardbau die bisherige Auswahl bei.
func DeleteUnmarkedAtStart(_ bool) error {
	return DeleteUnmarkedConnections()
}

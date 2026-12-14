//go:build !linux || !lukisaos

package api

// LocalReadsOnly is an opt-in policy for the lukisaOS Linux image.
const LocalReadsOnly = false

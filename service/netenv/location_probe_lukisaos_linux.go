//go:build linux && lukisaos

package netenv

// Standort nur aus lokalen Informationen ermitteln, auch nach einem VPN-Wechsel.
const allowLocationTraceroute = false

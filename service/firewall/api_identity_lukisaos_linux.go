//go:build lukisaos

package firewall

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

const installedTauri = "/usr/lib/portmaster/portmaster"

// The core has a private mount namespace (ProtectSystem, PrivateTmp).
// Compare the client with the host's init, and the executable with the
// packaged file as seen by the core. Neither a parent nor a path prefix
// confers authority. Recheck every holder for each new request.
func installedAPIClient(pid int) bool {
	if pid <= 1 {
		return false
	}
	if tampered, _ := checkProcessTampered(pid); tampered {
		return false
	}
	return matchesInstalledClient("/proc", pid, installedTauri, 0)
}

func matchesInstalledClient(proc string, pid int, installed string, uid uint32) bool {
	file, err := os.Lstat(installed)
	if err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0022 != 0 || file.Mode().Perm()&0111 == 0 {
		return false
	}
	meta, ok := file.Sys().(*syscall.Stat_t)
	if !ok || meta.Uid != uid {
		return false
	}

	// Pin the proc directory across both checks. Do not follow a reused PID.
	dir, err := os.Open(filepath.Join(proc, strconv.Itoa(pid)))
	if err != nil {
		return false
	}
	defer dir.Close()
	base := "/proc/self/fd/" + strconv.Itoa(int(dir.Fd()))
	host, err := os.Stat(filepath.Join(proc, "1/ns/mnt"))
	if err != nil {
		return false
	}
	mnt, err := os.Stat(base + "/ns/mnt")
	if err != nil || !os.SameFile(host, mnt) {
		return false
	}
	return sameClientImage(base, installed, file)
}

func sameClientImage(base, installed string, file os.FileInfo) bool {
	target, err := os.Readlink(base + "/exe")
	if err != nil || target != installed {
		return false
	}
	exe, err := os.Stat(base + "/exe")
	return err == nil && os.SameFile(file, exe)
}

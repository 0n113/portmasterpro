package interception

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/coreos/go-iptables/iptables"

	"github.com/safing/portmaster/base/log"
)

// The boot guard blocks the network from early boot until the core has set
// its own rules, so that nothing connects unfiltered in between. It is set by
// portmaster-boot-guard.service before network-pre.target and removed by the
// core once its rules are in place, or by recover-iptables.
//
// It allows loopback, DHCP and (for IPv6) ICMPv6, which address
// configuration needs, and connections that already exist, so that starting
// it on a running system does not cut them.
var (
	bootGuardV4Chains = []string{
		"filter PORTMASTER-BOOT-IN",
		"filter PORTMASTER-BOOT-OUT",
		"filter PORTMASTER-BOOT-FWD",
	}
	bootGuardV4Rules = []string{
		"filter PORTMASTER-BOOT-IN -i lo -j ACCEPT",
		"filter PORTMASTER-BOOT-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"filter PORTMASTER-BOOT-IN -p udp --sport 67 --dport 68 -j ACCEPT",
		"filter PORTMASTER-BOOT-IN -j DROP",
		"filter PORTMASTER-BOOT-OUT -o lo -j ACCEPT",
		"filter PORTMASTER-BOOT-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"filter PORTMASTER-BOOT-OUT -p udp --sport 68 --dport 67 -j ACCEPT",
		"filter PORTMASTER-BOOT-OUT -j DROP",
		"filter PORTMASTER-BOOT-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"filter PORTMASTER-BOOT-FWD -j DROP",
	}
	bootGuardV6Chains = bootGuardV4Chains
	bootGuardV6Rules  = []string{
		"filter PORTMASTER-BOOT-IN -i lo -j ACCEPT",
		"filter PORTMASTER-BOOT-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"filter PORTMASTER-BOOT-IN -p icmpv6 -j ACCEPT",
		"filter PORTMASTER-BOOT-IN -p udp --sport 547 --dport 546 -j ACCEPT",
		"filter PORTMASTER-BOOT-IN -j DROP",
		"filter PORTMASTER-BOOT-OUT -o lo -j ACCEPT",
		"filter PORTMASTER-BOOT-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"filter PORTMASTER-BOOT-OUT -p icmpv6 -j ACCEPT",
		"filter PORTMASTER-BOOT-OUT -p udp --sport 546 --dport 547 -j ACCEPT",
		"filter PORTMASTER-BOOT-OUT -j DROP",
		"filter PORTMASTER-BOOT-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"filter PORTMASTER-BOOT-FWD -j DROP",
	}
	bootGuardOnce = []string{
		"filter INPUT -j PORTMASTER-BOOT-IN",
		"filter OUTPUT -j PORTMASTER-BOOT-OUT",
		"filter FORWARD -j PORTMASTER-BOOT-FWD",
	}
)

// A locked-down stop must also cut existing connections. Preserve the
// upstream allowances for loopback and address configuration.
func init() {
	if keepBootGuard {
		established := func(s string) bool { return strings.Contains(s, "--ctstate ESTABLISHED,RELATED") }
		bootGuardV4Rules = slices.DeleteFunc(bootGuardV4Rules, established)
		bootGuardV6Rules = slices.DeleteFunc(bootGuardV6Rules, established)
	}
}

// ActivateBootGuard sets the boot guard rules.
func ActivateBootGuard() error {
	iptablesLock.Lock()
	defer iptablesLock.Unlock()
	return activateBootGuardLocked()
}

// A missing address at early boot does not mean the kernel lacks IPv6.
// Only an explicit kernel disable setting can waive IPv6 on lukisaOS.
var readIPv6Disable = func() ([]byte, error) { return os.ReadFile("/sys/module/ipv6/parameters/disable") }

func kernelIPv6Disabled() bool {
	value, err := readIPv6Disable()
	return err == nil && strings.TrimSpace(string(value)) == "1"
}

func guardFamilies() []iptables.Protocol {
	if keepBootGuard && kernelIPv6Disabled() {
		return []iptables.Protocol{iptables.ProtocolIPv4}
	}
	return []iptables.Protocol{iptables.ProtocolIPv4, iptables.ProtocolIPv6}
}

// The caller holds iptablesLock for the entire handover.
func activateBootGuardLocked() error {
	var result error
	for _, protocol := range guardFamilies() {
		rules, chains, name := bootGuardV4Rules, bootGuardV4Chains, "IPv4"
		if protocol == iptables.ProtocolIPv6 {
			rules, chains, name = bootGuardV6Rules, bootGuardV6Chains, "IPv6"
		}
		err := activateIPTables(protocol, rules, bootGuardOnce, chains, keepBootGuard)
		if !keepBootGuard {
			if err != nil && protocol == iptables.ProtocolIPv4 {
				return fmt.Errorf("boot guard (IPv4): %w", err)
			}
			if err != nil {
				log.Warningf("interception: boot guard not set for IPv6: %s", err)
			}
			continue
		}
		// Cover a partial install where the hook does not point at the guard yet.
		// Never suppress the original failure or skip the other address family.
		if err = errors.Join(err, setGuardFallback(protocol, err != nil)); err != nil {
			result = errors.Join(result, fmt.Errorf("boot guard (%s): %w", name, err))
		}
	}
	return result
}

// Never remove an unlabelled DROP that may belong to another application.
var guardFallback = []string{"-m", "comment", "--comment", "PORTMASTER-BOOT-FALLBACK", "-j", "DROP"}

func setGuardFallback(protocol iptables.Protocol, enabled bool) error {
	tbls, err := iptables.NewWithProtocol(protocol)
	if err != nil {
		return err
	}
	var result error
	for _, rule := range bootGuardOnce {
		fields := strings.Fields(rule)
		if enabled {
			err = tbls.InsertUnique(fields[0], fields[1], 1, guardFallback...)
		} else {
			err = tbls.DeleteIfExists(fields[0], fields[1], guardFallback...)
		}
		result = errors.Join(result, err)
	}
	return result
}

func ensureGuardJump(tbls *iptables.IPTables, fields []string) error {
	table, chain, spec := fields[0], fields[1], fields[2:]
	rules, err := tbls.List(table, chain)
	if err != nil {
		return err
	}
	wanted := "-A " + chain + " " + strings.Join(spec, " ")
	// Skip the policy line and match the entire, unconditional jump.
	for _, line := range rules {
		if strings.HasPrefix(line, "-A ") {
			if line == wanted {
				return nil
			}
			break
		}
	}
	if slices.Contains(rules, wanted) {
		// Protect the move. Removal by rule number could delete someone else's
		// rule if another manager changes the chain concurrently.
		if err = tbls.InsertUnique(table, chain, 1, guardFallback...); err != nil {
			return err
		}
		if err = tbls.Delete(table, chain, spec...); err != nil {
			return err
		}
	}
	return tbls.Insert(table, chain, 1, spec...)
}

// removeBootGuard removes the boot guard rules, if there are any, and
// reports whether it found them. The caller must hold iptablesLock.
func removeBootGuard() (removed bool) {
	for _, protocol := range guardFamilies() {
		tbls, err := iptables.NewWithProtocol(protocol)
		if err != nil {
			continue
		}
		for _, rule := range bootGuardOnce {
			parts := strings.Split(rule, " ")
			ok, err := tbls.Exists(parts[0], parts[1], parts[2:]...)
			if err != nil || !ok {
				continue
			}
			err = tbls.Delete(parts[0], parts[1], parts[2:]...)
			if err != nil {
				log.Warningf("interception: failed to remove boot guard rule %q: %s", rule, err)
				continue
			}
			removed = true
		}
		for _, chain := range bootGuardV4Chains {
			parts := strings.Split(chain, " ")
			exists, err := tbls.ChainExists(parts[0], parts[1])
			if err != nil || !exists {
				continue
			}
			_ = tbls.ClearChain(parts[0], parts[1])
			_ = tbls.DeleteChain(parts[0], parts[1])
		}
	}
	return removed
}

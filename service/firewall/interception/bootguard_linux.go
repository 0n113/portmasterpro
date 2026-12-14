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
// configuration needs. Only the default build also allows existing flows.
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
			err = ensureGuardFallback(tbls, fields[1])
		} else {
			err = deleteGuardRules(tbls, fields[1], guardFallback)
		}
		result = errors.Join(result, err)
	}
	return result
}

// InsertUnique would accept a displaced rule behind an earlier ACCEPT.
// Keep the old copy until the real guard is first again.
func ensureGuardFallback(tbls *iptables.IPTables, hook string) error {
	rules, err := tbls.List("filter", hook)
	if err == nil {
		for _, line := range rules {
			if strings.HasPrefix(line, "-A ") {
				if strings.ReplaceAll(line, `"PORTMASTER-BOOT-FALLBACK"`, "PORTMASTER-BOOT-FALLBACK") == "-A "+hook+" "+strings.Join(guardFallback, " ") {
					return nil
				}
				break
			}
		}
	}
	// Try to protect this hook even when listing failed.
	return errors.Join(err, tbls.Insert("filter", hook, 1, guardFallback...))
}

// Remove only exact matches. Bound retries when another manager adds copies.
func deleteGuardRules(tbls *iptables.IPTables, chain string, spec []string) error {
	for range 16 {
		exists, err := tbls.Exists("filter", chain, spec...)
		if err != nil || !exists {
			return err
		}
		if err := tbls.Delete("filter", chain, spec...); err != nil {
			return err
		}
	}
	return fmt.Errorf("too many duplicate guard rules on %s", chain)
}

func repairGuardChain(tbls *iptables.IPTables, chain string) error {
	// A previous version may still allow all existing connections.
	legacy := []string{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}
	if err := deleteGuardRules(tbls, chain, legacy); err != nil {
		return err
	}
	lines, err := tbls.List("filter", chain)
	if err != nil {
		return err
	}
	// An allowance behind DROP cannot be repaired with InsertUnique. Cover
	// the hook first and restore the chain in the configured order.
	drop := "-A " + chain + " -j DROP"
	if at := slices.Index(lines, drop); at >= 0 && at != len(lines)-1 {
		for _, rule := range bootGuardOnce {
			fields := strings.Fields(rule)
			if fields[3] == chain {
				if err := ensureGuardFallback(tbls, fields[1]); err != nil {
					return err
				}
				return tbls.ClearChain("filter", chain)
			}
		}
		return fmt.Errorf("unknown guard chain %s", chain)
	}
	return nil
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
		if err = ensureGuardFallback(tbls, chain); err != nil {
			return err
		}
		if err = tbls.Delete(table, chain, spec...); err != nil {
			return err
		}
	}
	return tbls.Insert(table, chain, 1, spec...)
}

// prepareCoreJump leaves each filter hook guarded until the queues are ready.
// Core jumps in other tables must already be first. Match whole rules so a
// conditional jump to the same target never counts as protection.
func prepareCoreJump(tbls *iptables.IPTables, fields []string, verifyOnly bool) error {
	table, chain, spec := fields[0], fields[1], fields[2:]
	rules, err := tbls.List(table, chain)
	if err != nil {
		return err
	}
	if len(rules) > 0 && strings.HasPrefix(rules[0], "-P ") {
		rules = rules[1:]
	}
	pos := 0
	if table == "filter" {
		if len(rules) == 0 || !slices.Contains(bootGuardOnce, "filter "+strings.TrimPrefix(rules[0], "-A ")) || !strings.HasPrefix(rules[0], "-A "+chain+" ") {
			return fmt.Errorf("guard is not first in %s", chain)
		}
		pos = 1
	}
	wanted := "-A " + chain + " " + strings.Join(spec, " ")
	if len(rules) > pos && rules[pos] == wanted {
		return nil
	}
	if verifyOnly {
		return fmt.Errorf("missing or displaced core rule in %s %s", table, chain)
	}
	if err := tbls.DeleteIfExists(table, chain, spec...); err != nil {
		return err
	}
	return tbls.Insert(table, chain, pos+1, spec...)
}

// Check both families before detaching even the first guard. A partial
// removal failure is a failed start and triggers the regular guarded stop.
func releaseGuardLocked() error {
	for _, protocol := range guardFamilies() {
		tbls, err := iptables.NewWithProtocol(protocol)
		if err != nil {
			return err
		}
		once := v4once
		if protocol == iptables.ProtocolIPv6 {
			once = v6once
		}
		for _, rule := range once {
			if err := prepareCoreJump(tbls, strings.Fields(rule), true); err != nil {
				return err
			}
		}
	}
	_, err := removeBootGuard()
	return err
}

// removeBootGuard removes the boot guard rules, if there are any, and
// reports whether it found them. The caller must hold iptablesLock.
func removeBootGuard() (removed bool, result error) {
	for _, protocol := range guardFamilies() {
		tbls, err := iptables.NewWithProtocol(protocol)
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		for _, rule := range bootGuardOnce {
			parts := strings.Fields(rule)
			table, hook, chain := parts[0], parts[1], parts[3]
			ok, err := tbls.Exists(table, hook, parts[2:]...)
			if err != nil {
				result = errors.Join(result, err)
				continue
			}
			if ok {
				if err = tbls.Delete(table, hook, parts[2:]...); err != nil {
					result = errors.Join(result, err)
					continue // Never flush a chain which may still be linked.
				}
				removed = true
			}
			exists, err := tbls.ChainExists(table, chain)
			if err != nil {
				result = errors.Join(result, err)
				continue
			}
			if !exists {
				continue
			}
			if err = tbls.ClearChain(table, chain); err != nil {
				result = errors.Join(result, err)
				continue
			}
			result = errors.Join(result, tbls.DeleteChain(table, chain))
		}
	}
	return removed, result
}

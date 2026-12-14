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
	if !keepBootGuard {
		if err := activateIPTables(iptables.ProtocolIPv4, bootGuardV4Rules, bootGuardOnce, bootGuardV4Chains, false); err != nil {
			return fmt.Errorf("boot guard (IPv4): %w", err)
		}
		if err := activateIPTables(iptables.ProtocolIPv6, bootGuardV6Rules, bootGuardOnce, bootGuardV6Chains, false); err != nil {
			log.Warningf("interception: boot guard not set for IPv6: %s", err)
		}
		return nil
	}
	families := guardFamilies()
	result := prepareAndLink(families, true)
	failed := result != nil
	// A partial guard must not free either family, even if a hook in the
	// other family failed. Keep the error that triggered the fallback.
	for _, protocol := range families {
		result = errors.Join(result, setGuardFallback(protocol, failed))
	}
	return result
}

// The caller holds iptablesLock. First prepare all required families, then
// attach the jumps. Existing protection stays in place during the rebuild.
func prepareAndLink(families []iptables.Protocol, guard bool) error {
	for _, link := range []bool{false, true} {
		var result error
		for _, protocol := range families {
			rules, chains, once := v4rules, v4chains, v4once
			if protocol == iptables.ProtocolIPv6 {
				rules, chains, once = v6rules, v6chains, v6once
			}
			if guard {
				rules, chains, once = bootGuardV4Rules, bootGuardV4Chains, bootGuardOnce
				if protocol == iptables.ProtocolIPv6 {
					rules, chains = bootGuardV6Rules, bootGuardV6Chains
				}
			}
			if link {
				rules, chains = nil, nil
			} else {
				once = nil
			}
			if err := activateIPTables(protocol, rules, once, chains, guard); err != nil {
				family := "IPv4"
				if protocol == iptables.ProtocolIPv6 {
					family = "IPv6"
				}
				result = errors.Join(result, fmt.Errorf("iptables (%s): %w", family, err))
			}
		}
		if result != nil {
			return result
		}
	}
	return nil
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
			err = deleteRuleCopies(tbls, "filter", fields[1], guardFallback)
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
func deleteRuleCopies(tbls *iptables.IPTables, table, chain string, spec []string) error {
	for range 16 {
		exists, err := tbls.Exists(table, chain, spec...)
		if err != nil || !exists {
			return err
		}
		if err := tbls.Delete(table, chain, spec...); err != nil {
			return err
		}
	}
	return fmt.Errorf("too many duplicate rules on %s", chain)
}

func repairGuardChain(tbls *iptables.IPTables, chain string, rules []string) error {
	// A previous version may still allow all existing connections.
	legacy := []string{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}
	if err := deleteRuleCopies(tbls, "filter", chain, legacy); err != nil {
		return err
	}
	lines, err := tbls.List("filter", chain)
	if err != nil {
		return err
	}
	// Check membership through -C: -S can render equivalent rules in
	// different formats. Counts also expose unexpected or duplicate rules.
	actual := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "-A ") {
			actual++
		}
	}
	if actual == 0 {
		// An existing empty chain may already be linked after a crash.
		for _, rule := range bootGuardOnce {
			fields := strings.Fields(rule)
			if fields[3] == chain {
				linked, err := tbls.Exists("filter", fields[1], fields[2:]...)
				if err != nil || !linked {
					return err
				}
				return ensureGuardFallback(tbls, fields[1])
			}
		}
		return fmt.Errorf("unknown guard chain %s", chain)
	}
	known := 0
	for _, rule := range rules {
		fields := strings.Fields(rule)
		if fields[1] != chain {
			continue
		}
		ok, err := tbls.Exists("filter", chain, fields[2:]...)
		if err != nil {
			return err
		}
		if ok {
			known++
		}
	}
	drop := "-A " + chain + " -j DROP"
	if actual != known || slices.Index(lines, drop) != len(lines)-1 {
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
			if line == wanted && singleJump(rules, wanted) {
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
		if err = deleteRuleCopies(tbls, table, chain, spec); err != nil {
			return err
		}
	}
	return tbls.Insert(table, chain, 1, spec...)
}

func singleJump(lines []string, wanted string) bool {
	first := slices.Index(lines, wanted)
	return first >= 0 && !slices.Contains(lines[first+1:], wanted)
}

func temporaryJump(spec []string) []string {
	return append([]string{"-m", "comment", "--comment", "TEMPORARY_RULE"}, spec...)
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
		if len(rules) == 0 || !singleJump(rules, rules[0]) || !strings.HasPrefix(rules[0], "-A "+chain+" ") ||
			!slices.Contains(bootGuardOnce, "filter "+strings.TrimPrefix(rules[0], "-A ")) {
			return fmt.Errorf("guard is absent, duplicated or displaced in %s", chain)
		}
		pos = 1
	}
	wanted := "-A " + chain + " " + strings.Join(spec, " ")
	// An interrupted rule-order repair may have left its tagged jump.
	temp := temporaryJump(spec)
	if verifyOnly {
		if found, err := tbls.Exists(table, chain, temp...); err != nil {
			return err
		} else if found {
			return fmt.Errorf("temporary jump remains in %s %s", table, chain)
		}
	} else if err := deleteRuleCopies(tbls, table, chain, temp); err != nil {
		return err
	}
	if len(rules) > pos && rules[pos] == wanted && singleJump(rules, wanted) {
		return nil
	}
	if verifyOnly {
		return fmt.Errorf("missing or displaced core rule in %s %s", table, chain)
	}
	if err := deleteRuleCopies(tbls, table, chain, spec); err != nil {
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

// iptables-nft meldet einen Sprung zu einer fehlenden Kette bei -C als
// Fehler. ChainExists deutet jeden Status 1 als fehlend. Nur eine gelungene
// Tabellenabfrage darf in diesem Fall das Überspringen bestätigen.
func cleanupTargetExists(tbls *iptables.IPTables, table, chain string) (bool, error) {
	exists, err := tbls.ChainExists(table, chain)
	if err != nil || exists {
		return exists, err
	}
	chains, err := tbls.ListChains(table)
	if err != nil {
		return false, err
	}
	if slices.Contains(chains, chain) {
		return false, fmt.Errorf("widersprüchliche Kettenabfrage für %s %s", table, chain)
	}
	return false, nil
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
			exists, err := cleanupTargetExists(tbls, table, chain)
			if err != nil || !exists {
				result = errors.Join(result, err)
				continue
			}
			ok, err := tbls.Exists(table, hook, parts[2:]...)
			if err != nil {
				result = errors.Join(result, err)
				continue
			}
			if ok {
				if err = deleteRuleCopies(tbls, table, hook, parts[2:]); err != nil {
					result = errors.Join(result, err)
					continue // Never flush a chain which may still be linked.
				}
				removed = true
			}
			result = errors.Join(result, tbls.ClearAndDeleteChain(table, chain))
		}
	}
	return removed, result
}

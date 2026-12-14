//go:build lukisaos

package interception

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Use only fake tools, including when a command is missing. No firewall,
// queue, or conntrack handle is opened during these tests.
func fakeGuardTools(t *testing.T) func() string {
	t.Helper()
	dir := t.TempDir()
	original := readIPv6Disable
	t.Cleanup(func() { readIPv6Disable = original })
	readIPv6Disable = func() ([]byte, error) { return []byte("0\n"), nil }
	t.Setenv("PATH", dir)
	t.Setenv("TEST_LOG", filepath.Join(dir, "calls"))
	t.Setenv("TEST_FAIL", "")
	t.Setenv("TEST_PRESENT", "")
	t.Setenv("TEST_MOVED", "")
	t.Setenv("TEST_MISSING", "")
	t.Setenv("TEST_PARTIAL", "")
	t.Setenv("TEST_FALLBACK", "")
	const script = `#!/bin/sh
echo "${0##*/} $*" >>"$TEST_LOG"
case "$*" in
  *"-C "*"--comment PORTMASTER-BOOT-FALLBACK "*) test -n "$TEST_FALLBACK" || test -e "$TEST_LOG.${0##*/}.$4" ;;
  *"-I "*"--comment PORTMASTER-BOOT-FALLBACK "*) test "${0##*/}" != "$TEST_FAIL" && : >"$TEST_LOG.${0##*/}.$4" ;;
  *"-S INPUT "*|*"-S OUTPUT "*|*"-S FORWARD "*)
    [ -n "$TEST_PRESENT" ] || exit 0
    case "$4" in INPUT) dst=IN;; OUTPUT) dst=OUT;; FORWARD) dst=FWD;; esac
    echo "-P $4 ACCEPT"
    [ "$TEST_MOVED" != "$4" ] || echo "-A $4 -j TEST"
    echo "-A $4 -j PORTMASTER-BOOT-$dst"
    ;;
  *"-C PORTMASTER-BOOT-IN -i lo "*) test -n "$TEST_PRESENT" && test -z "$TEST_MISSING" ;;
  *"-I PORTMASTER-BOOT-IN "*|*"-A PORTMASTER-BOOT-IN "*) test "${0##*/}" != "$TEST_PARTIAL" && test "${0##*/}" != "$TEST_FAIL" ;;
  --version) echo 'iptables v1.8.11 (nf_tables)' ;;
  *"-C "*) test -n "$TEST_PRESENT" ;;
  *"-S "*) exit 0 ;;
  *"-N "*) exit 1 ;; # Chain exists; ClearChain must issue a flush.
  *) test "${0##*/}" != "$TEST_FAIL" ;;
esac
`
	for _, name := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return func() string {
		b, err := os.ReadFile(os.Getenv("TEST_LOG"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
}

func TestLukisaOSGuardRepeat(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_PRESENT", "yes")
	if err := ActivateBootGuard(); err != nil {
		t.Fatal(err)
	}
	log := calls()
	if strings.Contains(log, "-D ") || strings.Contains(log, "-F ") || strings.Contains(log, "-A ") || strings.Contains(log, "-I ") {
		t.Fatalf("rewrote live guard:\n%s", log)
	}
}

func TestLukisaOSGuardIPv6Failure(t *testing.T) {
	fakeGuardTools(t)
	t.Setenv("TEST_FAIL", "ip6tables")
	if err := ActivateBootGuard(); err == nil {
		t.Fatal("IPv6 rule failure was ignored")
	}
}

func TestLukisaOSGuardExistingConnections(t *testing.T) {
	for _, rules := range [][]string{bootGuardV4Rules, bootGuardV6Rules} {
		for _, rule := range rules {
			if strings.Contains(rule, "ESTABLISHED") {
				t.Errorf("guard allows established connections: %s", rule)
			}
		}
	}
}

// A failed start also calls StopNfqueueInterception, potentially before any
// queues have been opened. Use exactly that state, with no kernel resources.
func stopWithoutQueues(t *testing.T) error {
	t.Helper()
	if isRunning.Load() || out4Queue != nil || in4Queue != nil || fwd4Queue != nil || out6Queue != nil || in6Queue != nil || fwd6Queue != nil {
		t.Fatal("expected an idle interception module")
	}
	old := shutdownSignal
	t.Cleanup(func() { shutdownSignal = old; isRunning.Store(false) })
	shutdownSignal = make(chan struct{})
	isRunning.Store(true)
	return StopNfqueueInterception()
}

func TestLukisaOSStopOrder(t *testing.T) {
	calls := fakeGuardTools(t)
	if err := stopWithoutQueues(t); err != nil {
		t.Fatal(err)
	}
	log := calls()
	firstRemoval := strings.Index(log, "-C OUTPUT -j PORTMASTER-INGEST-OUTPUT")
	if firstRemoval < 0 || strings.Contains(log, "-F PORTMASTER-BOOT") || strings.Contains(log, "-D OUTPUT -j PORTMASTER-BOOT") {
		t.Fatalf("rules not handed off to guard:\n%s", log)
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, hook := range []string{"INPUT", "OUTPUT", "FORWARD"} {
			if !strings.Contains(log[:firstRemoval], tool+" -t filter -I "+hook+" 1 -j PORTMASTER-BOOT-") {
				t.Fatalf("missing %s %s guard before teardown", tool, hook)
			}
		}
	}
	if err := StopNfqueueInterception(); err != nil || calls() != log {
		t.Fatal("repeated stop changed firewall state")
	}
}

func TestLukisaOSStopFailure(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_FAIL", "ip6tables")
	if err := stopWithoutQueues(t); err == nil || strings.Contains(calls(), "PORTMASTER-INGEST-") {
		t.Fatal("core rules must survive a failed guard installation")
	}
}

func TestLukisaOSRecover(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_PRESENT", "yes")
	if err := DeactivateNfqueueFirewall(); err != nil {
		t.Fatal(err)
	}
	log := calls()
	if !strings.Contains(log, "-D OUTPUT -j PORTMASTER-BOOT-OUT") || !strings.Contains(log, "-F PORTMASTER-INGEST-") || strings.Contains(log, "-I ") {
		t.Fatalf("explicit recovery left rules behind:\n%s", log)
	}
}

func TestLukisaOSGuardRepairsOrder(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_PRESENT", "yes")
	t.Setenv("TEST_MOVED", "OUTPUT")
	t.Setenv("TEST_MISSING", "loopback")
	if err := ActivateBootGuard(); err != nil {
		t.Fatal(err)
	}
	log := calls()
	if !strings.Contains(log, "-I PORTMASTER-BOOT-IN 1 -i lo -j ACCEPT") || !strings.Contains(log, "-I OUTPUT 1 -j PORTMASTER-BOOT-OUT") || strings.Contains(log, "-F ") {
		t.Fatal("missing allowance or displaced hook not repaired in place")
	}
	before := strings.Index(log, "-I OUTPUT 1 -m comment --comment PORTMASTER-BOOT-FALLBACK")
	remove := strings.Index(log, "-D OUTPUT -j PORTMASTER-BOOT-OUT")
	install := strings.Index(log, "-I OUTPUT 1 -j PORTMASTER-BOOT-OUT")
	after := strings.Index(log, "-D OUTPUT -m comment --comment PORTMASTER-BOOT-FALLBACK")
	if before < 0 || before >= remove || remove >= install || install >= after {
		t.Fatal("hook repair was not protected for the entire handover")
	}
}

func TestLukisaOSGuardPartialFailure(t *testing.T) {
	for _, tool := range []string{"iptables", "ip6tables"} {
		t.Run(tool, func(t *testing.T) {
			calls := fakeGuardTools(t)
			t.Setenv("TEST_PARTIAL", tool)
			if err := ActivateBootGuard(); err == nil {
				t.Fatal("installation error lost")
			}
			log := calls()
			for _, hook := range []string{"INPUT", "OUTPUT", "FORWARD"} {
				if !strings.Contains(log, tool+" -t filter -I "+hook+" 1 -m comment --comment PORTMASTER-BOOT-FALLBACK -j DROP") {
					t.Errorf("missing scoped fallback for %s", hook)
				}
			}
			if !strings.Contains(log, "ip6tables --version") {
				t.Fatal("did not attempt both families")
			}
		})
	}
}

func TestLukisaOSGuardFallbackRecovery(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_FALLBACK", "yes")
	t.Setenv("TEST_PRESENT", "yes")
	if err := DeactivateNfqueueFirewall(); err != nil {
		t.Fatal(err)
	}
	log := calls()
	for _, tool := range []string{"iptables", "ip6tables"} {
		if !strings.Contains(log, tool+" -t filter -D FORWARD -m comment --comment PORTMASTER-BOOT-FALLBACK -j DROP") || strings.Contains(log, "-D FORWARD -j DROP") {
			t.Errorf("expected removal of only tagged fallback for %s", tool)
		}
	}
}

func TestLukisaOSGuardKernelIPv6Disabled(t *testing.T) {
	calls := fakeGuardTools(t)
	readIPv6Disable = func() ([]byte, error) { return []byte("1\n"), nil }
	if interceptIPv6() {
		t.Fatal("disabled stack selected for interception")
	}
	if err := ActivateBootGuard(); err != nil {
		t.Fatal(err)
	}
	if err := stopWithoutQueues(t); err != nil {
		t.Fatal(err)
	}
	if err := DeactivateNfqueueFirewall(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(calls(), "ip6tables") || !strings.Contains(calls(), "iptables --version") {
		t.Fatal("expected only IPv4 on a disabled stack")
	}
	readIPv6Disable = func() ([]byte, error) { return nil, os.ErrNotExist }
	if !interceptIPv6() || len(guardFamilies()) != 2 {
		t.Fatal("missing sysfs entry must not disable IPv6 protection")
	}
}

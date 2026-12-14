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
	t.Setenv("PATH", dir)
	t.Setenv("TEST_LOG", filepath.Join(dir, "calls"))
	t.Setenv("TEST_FAIL", "")
	t.Setenv("TEST_PRESENT", "")
	const script = `#!/bin/sh
echo "${0##*/} $*" >>"$TEST_LOG"
case "$*" in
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
	if strings.Contains(log, "-F ") || strings.Contains(log, "-A ") || strings.Contains(log, "-I ") {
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

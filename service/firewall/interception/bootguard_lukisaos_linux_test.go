//go:build lukisaos

package interception

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreos/go-iptables/iptables"
	"github.com/hashicorp/go-multierror"

	"github.com/safing/portmaster/service/network/packet"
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
	if err := os.WriteFile(os.Getenv("TEST_LOG"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_FAIL", "")
	t.Setenv("TEST_PRESENT", "")
	t.Setenv("TEST_MOVED", "")
	t.Setenv("TEST_MISSING", "")
	t.Setenv("TEST_PARTIAL", "")
	t.Setenv("TEST_FALLBACK", "")
	t.Setenv("TEST_LEGACY", "")
	t.Setenv("TEST_REJECT", "")
	t.Setenv("TEST_CORE", "")
	t.Setenv("TEST_BROKEN", "")
	const script = `#!/bin/sh
echo "${0##*/} $*" >>"$TEST_LOG"
fallback="$TEST_LOG.${0##*/}.$4"
if [ -n "$TEST_REJECT" ]; then
  case "${0##*/} $*" in *"$TEST_REJECT"*) echo "TEST No such file or directory" >&2; exit 2 ;; esac
fi
case "$*" in
  *"-C PORTMASTER-BOOT-"*"--ctstate ESTABLISHED,RELATED "*)
    test -n "$TEST_LEGACY" && ! test -e "$TEST_LOG.old.${0##*/}.$4" ;;
  *"-D PORTMASTER-BOOT-"*"--ctstate ESTABLISHED,RELATED "*)
    : >"$TEST_LOG.old.${0##*/}.$4" ;;
  *"-C "*"--comment PORTMASTER-BOOT-FALLBACK "*)
    if test -e "$fallback"; then ! test -s "$fallback"; else test -n "$TEST_FALLBACK"; fi ;;
  *"-D "*"--comment PORTMASTER-BOOT-FALLBACK "*) echo gone >"$fallback" ;;
  *"-I "*"--comment PORTMASTER-BOOT-FALLBACK "*) test "${0##*/}" != "$TEST_FAIL" && : >"$fallback" ;;
  *"-S PORTMASTER-BOOT-IN "*)
    if [ -n "$TEST_BROKEN" ]; then
      echo "-A PORTMASTER-BOOT-IN -j DROP"
      echo "-A PORTMASTER-BOOT-IN -i lo -j ACCEPT"
    fi ;;
  *"-S INPUT "*|*"-S OUTPUT "*|*"-S FORWARD "*|*"-S POSTROUTING "*)
    [ -n "$TEST_PRESENT" ] || exit 0
    case "$4" in INPUT) dst=IN;; OUTPUT) dst=OUT;; FORWARD) dst=FWD;; esac
    echo "-P $4 ACCEPT"
    [ "$TEST_MOVED" != "$4" ] || echo "-A $4 -j TEST"
    if [ "$2" = filter ]; then
      echo "-A $4 -j PORTMASTER-BOOT-$dst"
      target=PORTMASTER-FILTER
    elif [ "$2" = nat ]; then target=PORTMASTER-REDIRECT
    elif [ "$4" = POSTROUTING ]; then target=PORTMASTER-ENFORCE
    else target=PORTMASTER-INGEST-$4
    fi
    [ "$TEST_CORE" != moved ] || echo "-A $4 -j TEST"
    if [ "$TEST_CORE" = conditional ] && [ "${0##*/}" = ip6tables ] && [ "$4" = FORWARD ]; then
      echo "-A $4 -p udp -j $target"
    elif [ -n "$TEST_CORE" ]; then echo "-A $4 -j $target"; fi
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
	t.Cleanup(func() { shutdownSignal = old; isRunning.Store(false); guardRetry = false })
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

type guardTestQueue struct {
	onClose func()
}

func (*guardTestQueue) PacketChannel() <-chan packet.Packet { return nil }
func (q *guardTestQueue) Destroy()                          { q.onClose() }

// Unlike a failed start without queues, a normal stop must keep all six
// queues until both guards have taken over. A failed stop must be retryable.
func TestLukisaOSStopHandover(t *testing.T) {
	calls := fakeGuardTools(t)
	queues := []*nfQueue{&in4Queue, &out4Queue, &fwd4Queue, &in6Queue, &out6Queue, &fwd6Queue}
	if isRunning.Load() || isStarted.Load() || disableInterception {
		t.Fatal("expected an idle interception module")
	}
	for _, q := range queues {
		if *q != nil {
			t.Fatal("unexpected queue")
		}
	}
	old := shutdownSignal
	t.Cleanup(func() {
		for _, q := range queues {
			*q = nil
		}
		shutdownSignal = old
		guardRetry = false
		isStarted.Store(false)
		isRunning.Store(false)
	})
	shutdownSignal = make(chan struct{})
	isRunning.Store(true)
	isStarted.Store(true)
	closes := 0
	var first string
	for _, q := range queues {
		*q = &guardTestQueue{onClose: func() {
			if closes == 0 {
				first = calls()
			}
			closes++
		}}
	}
	t.Setenv("TEST_PARTIAL", "ip6tables")
	if err := stop(); err == nil || closes != 0 || !isRunning.Load() || !isStarted.Load() {
		t.Fatalf("stop reported %v with %d queues closed despite failed handover", err, closes)
	}
	select {
	case <-shutdownSignal:
		t.Fatal("stopped the packet handler before handover")
	default:
	}
	if strings.Contains(calls(), "PORTMASTER-INGEST-") {
		t.Fatal("removed core rules on failed handover")
	}
	// A failed start may also have reached this state with only some
	// queues open. It must not be reported as a successful restart.
	if err := StartNfqueueInterception(nil); !errors.Is(err, errGuardHandover) {
		t.Fatal("reported a pending handover as a healthy restart")
	}
	t.Setenv("TEST_PARTIAL", "")
	before := calls()
	if err := stop(); err != nil || closes != len(queues) {
		t.Fatalf("retry: %v, %d queues closed", err, closes)
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, hook := range []string{"INPUT", "OUTPUT", "FORWARD"} {
			if !strings.Contains(strings.TrimPrefix(first, before), tool+" -t filter -I "+hook+" 1 -j PORTMASTER-BOOT-") {
				t.Errorf("closed queues before %s %s was covered", tool, hook)
			}
		}
	}
}

func TestLukisaOSGuardRecoveryFailures(t *testing.T) {
	for _, cmd := range []string{"-C INPUT -j PORTMASTER-BOOT-IN", "-D INPUT -j PORTMASTER-BOOT-IN", "-S PORTMASTER-BOOT-IN", "-F PORTMASTER-BOOT-IN", "-X PORTMASTER-BOOT-IN"} {
		t.Run(cmd, func(t *testing.T) {
			calls := fakeGuardTools(t)
			t.Setenv("TEST_PRESENT", "yes")
			t.Setenv("TEST_REJECT", "iptables -t filter "+cmd)
			var filtered *multierror.Error
			if err := DeactivateNfqueueFirewall(); err == nil || errors.As(err, &filtered) {
				t.Fatalf("ignored %s", cmd)
			}
			if !strings.Contains(calls(), "ip6tables -t filter -D FORWARD -j PORTMASTER-BOOT-FWD") {
				t.Fatal("skipped IPv6 cleanup")
			}
			t.Setenv("TEST_REJECT", "")
			if err := DeactivateNfqueueFirewall(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLukisaOSGuardRepairBehindDrop(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_PRESENT", "yes")
	t.Setenv("TEST_FALLBACK", "yes")
	t.Setenv("TEST_MOVED", "INPUT")
	t.Setenv("TEST_BROKEN", "yes")
	t.Setenv("TEST_MISSING", "loopback")
	if err := ActivateBootGuard(); err != nil {
		t.Fatal(err)
	}
	log := calls()
	for _, tool := range []string{"iptables", "ip6tables"} {
		add := strings.Index(log, tool+" -t filter -I INPUT 1 -m comment --comment PORTMASTER-BOOT-FALLBACK")
		flush := strings.Index(log, tool+" -t filter -F PORTMASTER-BOOT-IN")
		restore := strings.Index(log, tool+" -t filter -I PORTMASTER-BOOT-IN 1 -i lo -j ACCEPT")
		guard := strings.Index(log, tool+" -t filter -I INPUT 1 -j PORTMASTER-BOOT-IN")
		remove := strings.Index(log, tool+" -t filter -D INPUT -m comment --comment PORTMASTER-BOOT-FALLBACK")
		if add < 0 || add >= flush || flush >= restore || restore >= guard || guard >= remove {
			t.Errorf("%s repair not guarded throughout", tool)
		}
	}
}

func TestLukisaOSReleaseAfterBothFamilies(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_PRESENT", "yes")
	t.Setenv("TEST_CORE", "conditional")
	iptablesLock.Lock()
	defer iptablesLock.Unlock()
	if err := releaseGuardLocked(); err == nil || strings.Contains(calls(), "-D ") {
		t.Fatal("released guard despite conditional IPv6 rule")
	}
	t.Setenv("TEST_CORE", "ready")
	if err := releaseGuardLocked(); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, hook := range []string{"INPUT", "OUTPUT", "FORWARD"} {
			if !strings.Contains(calls(), tool+" -t filter -D "+hook+" -j PORTMASTER-BOOT-") {
				t.Errorf("guard still linked on %s %s", tool, hook)
			}
		}
	}
}

func TestLukisaOSGuardLegacyRules(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_PRESENT", "yes")
	t.Setenv("TEST_LEGACY", "yes")
	if err := ActivateBootGuard(); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, chain := range []string{"IN", "OUT", "FWD"} {
			if !strings.Contains(calls(), tool+" -t filter -D PORTMASTER-BOOT-"+chain+" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT") {
				t.Errorf("kept legacy allowance in %s %s", tool, chain)
			}
		}
	}
}

func TestLukisaOSCoreJumpPositions(t *testing.T) {
	calls := fakeGuardTools(t)
	t.Setenv("TEST_PRESENT", "yes")
	t.Setenv("TEST_CORE", "moved")
	for _, protocol := range []iptables.Protocol{iptables.ProtocolIPv4, iptables.ProtocolIPv6} {
		if err := activateIPTables(protocol, nil, v4once, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, hook := range []string{"INPUT", "OUTPUT", "FORWARD"} {
			if !strings.Contains(calls(), tool+" -t filter -I "+hook+" 2 -j PORTMASTER-FILTER") || !strings.Contains(calls(), tool+" -t mangle -I "+hook+" 1 -j PORTMASTER-INGEST-"+hook) {
				t.Errorf("%s %s core not immediately behind guard or mangle chain not first", tool, hook)
			}
		}
	}
}

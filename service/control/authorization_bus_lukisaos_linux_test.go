//go:build linux && lukisaos && pause_bus_test

package control

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// Der zusätzliche Build-Tag schließt den Buseinzeltest aus dem normalen Bau aus.
// Die Kindprozesse teilen ausschließlich einen neu gestarteten Testbus.
//
//nolint:paralleltest // Die Busadresse und der lokale Pausenzustand gelten pro Prozess.
func TestLukisaOSPausePrivateBus(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	daemon := exec.CommandContext(ctx, "dbus-daemon", "--session", "--nofork", "--nopidfile", "--print-address=1")
	out, err := daemon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = daemon.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemon.Process.Kill(); _ = daemon.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	address := strings.TrimSpace(line)
	if err != nil || !strings.HasPrefix(address, "unix:") {
		t.Fatal("kein privater Testbus")
	}
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", address)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", address)
	bus, err := dbus.Connect(address, dbus.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()

	type decision struct {
		Allowed, Challenge bool
		Details            map[string]string
	}
	var grant, hold, silent atomic.Bool
	var expected atomic.Value
	expected.Store("org.lukisaos.firewall.pause-5")
	asked, canceled := make(chan string, 1), make(chan string, 1)
	abort := func(id string) *dbus.Error { canceled <- id; return nil }
	var requests atomic.Int32
	check := func(sender dbus.Sender, msg dbus.Message, subject pauseSubject, action string, _ map[string]string, flags uint32, id string) (decision, *dbus.Error) {
		caller, _ := subject.Details["name"].Value().(string)
		if msg.Headers[dbus.FieldSignature].Value() != dbus.SignatureOf(subject, action, map[string]string{}, flags, id) ||
			subject.Kind != "system-bus-name" || !strings.HasPrefix(caller, ":") || caller == string(sender) ||
			action != expected.Load() || flags > 1 || id == "" {
			return decision{}, dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", nil)
		}
		if flags == 0 {
			return decision{silent.Load(), !silent.Load(), map[string]string{}}, nil
		}
		requests.Add(1)
		if hold.Load() {
			asked <- id
			<-ctx.Done()
		}
		return decision{grant.Load(), false, map[string]string{}}, nil
	}
	if err = bus.ExportMethodTable(map[string]any{"CheckAuthorization": check, "CancelCheckAuthorization": abort}, "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority"); err != nil {
		t.Fatal(err)
	}
	reply, err := bus.RequestName("org.freedesktop.PolicyKit1", dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal("Polkit-Attrappe nicht verfügbar")
	}

	c := newTestControlWithInstance(t)
	c.instance = &controlTestInstance{}
	defer func() {
		c.mgr.Cancel()
		if !c.mgr.WaitForWorkers(2 * time.Second) {
			t.Error("Testdienst blieb aktiv")
		}
	}()
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Stop() }()
	for {
		var present bool
		if err := bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, "org.lukisaos.Firewall").Store(&present); err != nil {
			t.Fatal("Dienst fehlt am Testbus")
		}
		if present {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	command := func(ctx context.Context, interactive bool, member, seconds string) *exec.Cmd {
		method := "org.lukisaos.Firewall." + member
		args := []string{"call", "--system", "--timeout", "5", "--dest", "org.lukisaos.Firewall", "--object-path", "/org/lukisaos/Firewall", "--method", method}
		if interactive {
			args = append(args, "--interactive")
		}
		if seconds != "" {
			args = append(args, "uint32 "+seconds)
		}
		return exec.CommandContext(ctx, "gdbus", args...)
	}
	call := func(interactive bool, member, seconds string) (string, error) {
		output, err := command(ctx, interactive, member, seconds).CombinedOutput()
		return strings.TrimSpace(string(output)), err
	}
	if _, err := call(false, "Pause", "300"); err == nil || requests.Load() != 0 || LocalPauseActive() {
		t.Fatal("fehlendes Interaktionsflag akzeptiert")
	}
	if _, err := call(true, "Pause", "301"); err == nil || requests.Load() != 0 || LocalPauseActive() {
		t.Fatal("ungültige Dauer akzeptiert")
	}
	if text, err := call(true, "Pause", "300"); err == nil || !strings.Contains(text, "AccessDenied") || requests.Load() != 1 || LocalPauseActive() {
		t.Fatalf("Ablehnung fehlt, Anfragen %d", requests.Load())
	}
	grant.Store(true)
	if text, err := call(true, "Pause", "300"); err != nil || text != "()" || requests.Load() != 2 || !LocalPauseActive() {
		t.Fatalf("Pause(u) fehlgeschlagen, Anfragen %d", requests.Load())
	}
	if err := c.resume(); err != nil || LocalPauseActive() {
		t.Fatal("Pause blieb aktiv")
	}

	expected.Store("org.lukisaos.firewall.disable")
	if _, err := call(false, "Disable", ""); err == nil || requests.Load() != 2 || LocalPauseActive() {
		t.Fatal("Aus ohne Interaktionsflag")
	}
	silent.Store(true)
	if _, err := call(true, "Disable", ""); err == nil || requests.Load() != 2 || LocalPauseActive() {
		t.Fatal("Aus mit pauschaler Freigabe")
	}
	silent.Store(false)
	grant.Store(false)
	if _, err := call(true, "Disable", ""); err == nil || requests.Load() != 3 || LocalPauseActive() {
		t.Fatal("Aus trotz Ablehnung")
	}
	grant.Store(true)
	if text, err := call(true, "Disable", ""); err != nil || text != "()" || requests.Load() != 4 || !LocalFirewallDisabled() || !LocalPauseActive() {
		t.Fatal("Disable() fehlgeschlagen")
	}
	expected.Store("org.lukisaos.firewall.resume")
	if _, err := call(false, "Resume", ""); err == nil || requests.Load() != 4 || !LocalFirewallDisabled() {
		t.Fatal("Fortsetzen ohne Interaktionsflag")
	}
	grant.Store(false)
	if _, err := call(true, "Resume", ""); err == nil || requests.Load() != 5 || !LocalFirewallDisabled() {
		t.Fatal("Fortsetzen trotz Ablehnung")
	}
	grant.Store(true)
	expected.Store("org.lukisaos.firewall.pause-5")
	if text, err := call(true, "Pause", "300"); err != nil || text != "()" || requests.Load() != 6 || !LocalPauseActive() || LocalFirewallDisabled() {
		t.Fatal("Wechsel von Aus zu Pause fehlgeschlagen")
	}
	expected.Store("org.lukisaos.firewall.resume")
	if text, err := call(true, "Resume", ""); err != nil || text != "()" || requests.Load() != 7 || LocalPauseActive() || LocalFirewallDisabled() {
		t.Fatal("Fortsetzen fehlgeschlagen")
	}
	expected.Store("org.lukisaos.firewall.pause-5")

	// Der Client verschwindet während der Rückfrage. Der Abbruch muss
	// genau die noch offene Anfrage erreichen.
	hold.Store(true)
	clientCtx, stopClient := context.WithCancel(ctx)
	defer stopClient()
	cmd := command(clientCtx, true, "Pause", "300")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stopClient(); _ = cmd.Wait() }()
	var pending string
	select {
	case pending = <-asked:
	case <-time.After(3 * time.Second):
		t.Fatal("Rückfrage fehlt")
	}
	stopClient()
	select {
	case id := <-canceled:
		if id != pending || LocalPauseActive() {
			t.Fatal("falscher Abbruch")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Abmeldung ohne Abbruch")
	}
}

//go:build linux && lukisaos

package control

import (
	"context"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/safing/portmaster/service/mgr"
)

const (
	pauseName     = "org.lukisaos.Firewall"
	pausePath     = "/org/lukisaos/Firewall"
	pauseAction   = "org.lukisaos.firewall.pause-"
	disableAction = "org.lukisaos.firewall.disable"
	resumeAction  = "org.lukisaos.firewall.resume"
	authority     = "org.freedesktop.PolicyKit1.Authority"
)

var errPauseBus = errors.New("firewall pause unavailable")

type pauseAuthorization struct {
	mu     sync.Mutex
	stop   context.CancelFunc
	busy   sync.Mutex
	sender dbus.Sender
	abort  context.CancelFunc
}

func (c *Control) startPauseAuthorization() {
	a := &c.pauseAuthorization
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stop != nil {
		return
	}
	ctx, cancel := context.WithCancel(c.mgr.Ctx())
	a.stop = cancel
	// Bus failures must not block startup or suspend filtering. The manager
	// retries a failed worker with backoff independently of the firewall.
	c.mgr.Go("pause authorization", func(_ *mgr.WorkerCtx) error {
		if ctx.Err() != nil {
			return nil
		}
		return c.servePause(ctx)
	})
}

func (c *Control) stopPauseAuthorization() {
	a := &c.pauseAuthorization
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stop != nil {
		a.stop()
		a.stop = nil
	}
}

func (c *Control) servePause(parent context.Context) error {
	// Allow a pending dialog to be cancelled before closing our private connection.
	busCtx, closeBus := context.WithCancel(context.WithoutCancel(parent))
	defer closeBus()
	startup := time.AfterFunc(5*time.Second, closeBus)
	defer startup.Stop()
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(busCtx))
	if err != nil {
		return errPauseBus
	}
	defer conn.Close()
	signals := make(chan *dbus.Signal, 16)
	conn.Signal(signals)
	if err := conn.AddMatchSignalContext(parent,
		dbus.WithMatchSender("org.freedesktop.DBus"),
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(2, ""),
	); err != nil {
		return errPauseBus
	}
	ctx, cancel := context.WithCancel(parent)
	a := &c.pauseAuthorization
	defer func() {
		cancel()
		a.busy.Lock()
		a.busy.Unlock()
	}()
	e := &pauseEndpoint{
		ctx: ctx, state: a, bus: conn.BusObject().CallWithContext,
		policy:  conn.Object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority").CallWithContext,
		apply:   c.pauseWithApproval,
		disable: c.disableWithApproval,
		resume:  c.resume,
	}
	if err := conn.ExportMethodTable(map[string]any{"Pause": e.Pause, "Disable": e.Disable, "Resume": e.Resume}, pausePath, pauseName); err != nil {
		return errPauseBus
	}
	reply, err := conn.RequestName(pauseName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner || !startup.Stop() {
		return errPauseBus
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case s, ok := <-signals:
			if !ok {
				return errPauseBus
			}
			a.senderGone(s)
		}
	}
}

func (a *pauseAuthorization) senderGone(s *dbus.Signal) {
	if s == nil || s.Sender != "org.freedesktop.DBus" || s.Name != "org.freedesktop.DBus.NameOwnerChanged" || len(s.Body) != 3 || s.Body[2] != "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.abort != nil && s.Body[0] == string(a.sender) && s.Body[1] == string(a.sender) {
		a.abort()
	}
}

type pauseCall func(context.Context, string, dbus.Flags, ...any) *dbus.Call
type pauseEndpoint struct {
	ctx         context.Context
	state       *pauseAuthorization
	bus, policy pauseCall
	apply       func(time.Duration, func() bool) error
	disable     func(func() bool) error
	resume      func() error
}

type pauseSubject struct {
	Kind    string
	Details map[string]dbus.Variant
}

func (e *pauseEndpoint) connected(ctx context.Context, sender dbus.Sender) bool {
	var present bool
	return e.bus(ctx, "org.freedesktop.DBus.NameHasOwner", 0, string(sender)).Store(&present) == nil && present
}

// Vor und nach dem Dialog muss dieselbe Aktion für denselben Busabsender
// eine Bestätigung erfordern. Eine pauschale oder gespeicherte Freigabe
// genügt nicht. Die Richtlinie verlangt auth_admin ohne Zwischenspeicherung.
func (e *pauseEndpoint) authorized(ctx context.Context, sender dbus.Sender, action string) bool {
	subject := pauseSubject{"system-bus-name", map[string]dbus.Variant{"name": dbus.MakeVariant(string(sender))}}
	const allowUserInteraction = uint32(1)
	for _, flags := range []uint32{0, allowUserInteraction, 0} {
		if ctx.Err() != nil {
			return false
		}
		id := rand.Text()
		var result struct {
			Allowed, Challenge bool
			Details            map[string]string
		}
		err := e.policy(ctx, authority+".CheckAuthorization", 0, subject, action, map[string]string{}, flags, id).Store(&result)
		if ctx.Err() != nil {
			// Die lokale Abbruchmeldung allein beendet den Polkit-Dialog nicht.
			cleanup, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			e.policy(cleanup, authority+".CancelCheckAuthorization", dbus.FlagNoAutoStart, id)
			return false
		}
		interactive := flags == allowUserInteraction
		if err != nil || result.Allowed != interactive || result.Challenge == interactive {
			return false
		}
		// Polkit liefert bei gespeicherten Rechten unter anderem "1" oder "true".
		for _, key := range []string{"polkit.temporary_authorization_id", "polkit.dismissed", "polkit.retains_authorization_after_challenge"} {
			if result.Details[key] != "" {
				return false
			}
		}
	}
	return true
}

func (e *pauseEndpoint) Pause(sender dbus.Sender, msg dbus.Message, seconds uint32) *dbus.Error {
	// Ursprünglichen Typ prüfen, bevor eine Konvertierung von godbus greift.
	if e.apply == nil || len(msg.Body) != 1 || msg.Body[0] != seconds || (seconds != 300 && seconds != 900 && seconds != 3600) {
		return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", nil)
	}
	action := pauseAction + strconv.Itoa(int(seconds/60))
	return e.request(sender, msg, action, func(valid func() bool) error {
		return e.apply(time.Duration(seconds)*time.Second, valid)
	})
}

func (e *pauseEndpoint) Disable(sender dbus.Sender, msg dbus.Message) *dbus.Error {
	if len(msg.Body) != 0 {
		return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", nil)
	}
	return e.request(sender, msg, disableAction, e.disable)
}

// Nur das manuelle Fortsetzen benötigt eine neue Freigabe.
// Der interne Ablauf einer befristeten Pause bleibt unabhängig vom Bus.
func (e *pauseEndpoint) Resume(sender dbus.Sender, msg dbus.Message) *dbus.Error {
	if e.resume == nil || len(msg.Body) != 0 {
		return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", nil)
	}
	return e.request(sender, msg, resumeAction, func(_ func() bool) error { return e.resume() })
}

func (e *pauseEndpoint) request(sender dbus.Sender, msg dbus.Message, action string, apply func(func() bool) error) *dbus.Error {
	denied := dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", nil)
	if apply == nil || !strings.HasPrefix(string(sender), ":") || len(sender) < 2 ||
		msg.Flags&dbus.FlagAllowInteractiveAuthorization == 0 || msg.Flags&dbus.FlagNoReplyExpected != 0 ||
		msg.Headers[dbus.FieldDestination].Value() != pauseName || msg.Headers[dbus.FieldInterface].Value() != pauseName {
		return denied
	}
	a := e.state
	if !a.busy.TryLock() {
		return denied
	}
	defer a.busy.Unlock()
	ctx, cancel := context.WithTimeout(e.ctx, 90*time.Second)
	defer cancel()
	a.mu.Lock()
	a.sender, a.abort = sender, cancel
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.sender, a.abort = "", nil
		a.mu.Unlock()
	}()
	if ctx.Err() != nil || !e.connected(ctx, sender) || !e.authorized(ctx, sender, action) || !e.connected(ctx, sender) {
		return denied
	}
	// Während der Bereinigung müssen Dienstende und Absenderverlust
	// weiterhin abbrechen können. Kein Warten mit gesperrtem a.mu.
	valid := func() bool {
		if ctx.Err() != nil {
			return false
		}
		check, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		return e.connected(check, sender) && check.Err() == nil
	}
	if ctx.Err() != nil || apply(valid) != nil {
		return denied
	}
	return nil
}

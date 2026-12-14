//go:build linux && lukisaos

package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

const testSender dbus.Sender = ":1.41"

func pauseMessage(seconds uint32) dbus.Message {
	return dbus.Message{
		Flags: dbus.FlagAllowInteractiveAuthorization,
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldDestination: dbus.MakeVariant("org.lukisaos.Firewall"),
			dbus.FieldInterface:   dbus.MakeVariant("org.lukisaos.Firewall"),
		},
		Body: []any{seconds},
	}
}

func testDecision(allowed, challenge bool, details map[string]string) *dbus.Call {
	return &dbus.Call{Body: []any{[]any{allowed, challenge, details}}}
}

func testPauseEndpoint(t *testing.T) *pauseEndpoint {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	return &pauseEndpoint{
		ctx: ctx, state: &pauseAuthorization{stop: cancel},
		bus: func(_ context.Context, method string, _ dbus.Flags, args ...any) *dbus.Call {
			if method != "org.freedesktop.DBus.NameHasOwner" || len(args) != 1 || args[0] != string(testSender) {
				t.Error("unexpected owner lookup")
			}
			return &dbus.Call{Body: []any{true}}
		},
		policy: func(context.Context, string, dbus.Flags, ...any) *dbus.Call {
			t.Error("unexpected authorization request")
			return &dbus.Call{Err: errors.New("TEST")}
		},
		apply: func(time.Duration, func() bool) error { t.Error("unexpected pause"); return nil },
	}
}

//nolint:paralleltest // Die Filterfreigabe gilt für den ganzen Dienst.
func TestLukisaOSPauseFinalOwner(t *testing.T) {
	for _, change := range []string{"cancel", "lost", "signal", "ok"} {
		for _, action := range []string{"pause", "disable"} {
			t.Run(change+"/"+action, func(t *testing.T) {
				c := newTestControlWithInstance(t)
				defer c.mgr.Cancel()
				defer func() { _ = c.resume() }()
				e := testPauseEndpoint(t)
				e.apply = c.pauseWithApproval
				e.disable = c.disableWithApproval
				ctx, cancel := context.WithCancel(e.ctx)
				defer cancel()
				e.ctx = ctx
				connected := true
				e.bus = func(context.Context, string, dbus.Flags, ...any) *dbus.Call {
					return &dbus.Call{Body: []any{connected}}
				}
				e.policy = func(_ context.Context, _ string, _ dbus.Flags, args ...any) *dbus.Call {
					dialog := args[3] == uint32(1)
					return testDecision(dialog, !dialog, nil)
				}
				c.instance = &testFilterState{probe: func(enter bool) {
					if !enter {
						return
					}
					switch change {
					case "cancel":
						cancel()
					case "lost":
						connected = false
					case "signal":
						e.state.senderGone(&dbus.Signal{
							Sender: "org.freedesktop.DBus",
							Name:   "org.freedesktop.DBus.NameOwnerChanged",
							Body:   []any{string(testSender), string(testSender), ""},
						})
					}
				}}
				msg := pauseMessage(300)
				var result *dbus.Error
				if action == "pause" {
					result = e.Pause(testSender, msg, 300)
				} else {
					msg.Body = nil
					result = e.Disable(testSender, msg)
				}
				if (result == nil) != (change == "ok") || LocalPauseActive() != (change == "ok") {
					t.Fatal("Freigabe passt nicht zum Inhaber nach der Bereinigung")
				}
			})
		}
	}
}

func TestLukisaOSPauseFreshAuthorization(t *testing.T) {
	t.Parallel()
	endpoint := testPauseEndpoint(t)
	ids := make(map[string]bool)
	var applied []time.Duration
	actions := []string{"pause-5", "pause-15", "pause-60", "pause-5"}
	endpoint.policy = func(ctx context.Context, method string, _ dbus.Flags, args ...any) *dbus.Call {
		if method != "org.freedesktop.PolicyKit1.Authority.CheckAuthorization" || dbus.SignatureOf(args...).String() != "(sa{sv})sa{ss}us" {
			t.Fatal("wrong policy call")
		}
		s := args[0].(pauseSubject)
		if s.Kind != "system-bus-name" || len(s.Details) != 1 || s.Details["name"].Value() != string(testSender) || args[1] != "org.lukisaos.firewall."+actions[len(applied)] || args[3] != []uint32{0, 1, 0}[len(ids)%3] {
			t.Error("wrong subject, action or flags")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("unbounded authorization")
		}
		id := args[4].(string)
		if id == "" || ids[id] {
			t.Error("reused cancellation ID")
		}
		ids[id] = true
		interactive := args[3] == uint32(1)
		return testDecision(interactive, !interactive, map[string]string{})
	}
	endpoint.apply = func(d time.Duration, _ func() bool) error { applied = append(applied, d); return nil }
	for i, seconds := range []uint32{300, 900, 3600, 300} {
		if err := endpoint.Pause(testSender, pauseMessage(seconds), seconds); err != nil {
			t.Fatal(err)
		}
		if len(applied) != i+1 || applied[i] != time.Duration(seconds)*time.Second || len(ids) != 3*(i+1) {
			t.Fatal("missing fresh decision or wrong duration")
		}
	}
}

func TestLukisaOSPauseRejectArguments(t *testing.T) {
	t.Parallel()
	e := testPauseEndpoint(t)
	for _, s := range []uint32{0, 30, 299, 301, 901, 3601, ^uint32(0)} {
		if e.Pause(testSender, pauseMessage(s), s) == nil {
			t.Error("wrong duration accepted")
		}
	}
	for _, sender := range []dbus.Sender{"", "TEST.Client"} {
		if e.Pause(sender, pauseMessage(300), 300) == nil {
			t.Error("invalid caller")
		}
	}
	for _, change := range []func(*dbus.Message){
		func(m *dbus.Message) { m.Flags = 0 },
		func(m *dbus.Message) { m.Flags |= dbus.FlagNoReplyExpected },
		func(m *dbus.Message) { m.Body = []any{int32(300)} },
		func(m *dbus.Message) { m.Body = []any{"TEST", uint32(300)} },
		func(m *dbus.Message) { delete(m.Headers, dbus.FieldInterface) },
		func(m *dbus.Message) { delete(m.Headers, dbus.FieldDestination) },
	} {
		m := pauseMessage(300)
		change(&m)
		if e.Pause(testSender, m, 300) == nil {
			t.Error("invalid message accepted")
		}
	}
}

func TestLukisaOSPauseFailClosed(t *testing.T) {
	t.Parallel()
	for _, answer := range []*dbus.Call{
		{Err: errors.New("TEST private error")}, {},
		testDecision(false, false, nil), testDecision(false, true, nil), testDecision(true, true, nil),
		testDecision(true, false, map[string]string{"polkit.temporary_authorization_id": "TEST"}),
		testDecision(true, false, map[string]string{"polkit.dismissed": "true"}),
		testDecision(true, false, map[string]string{"polkit.retains_authorization_after_challenge": "true"}),
		testDecision(true, false, map[string]string{"polkit.retains_authorization_after_challenge": "1"}),
		testDecision(true, false, map[string]string{"polkit.retains_authorization_after_challenge": "TEST"}),
	} {
		e := testPauseEndpoint(t)
		e.policy = func(_ context.Context, _ string, _ dbus.Flags, args ...any) *dbus.Call {
			if args[3] == uint32(0) {
				return testDecision(false, true, nil)
			}
			return answer
		}
		if err := e.Pause(testSender, pauseMessage(300), 300); err == nil || len(err.Body) != 0 {
			t.Fatal("invalid decision accepted or details exposed")
		}
	}
}

func TestLukisaOSPauseOwnerCheck(t *testing.T) {
	t.Parallel()
	for _, goneAt := range []int{1, 2} {
		e := testPauseEndpoint(t)
		checks := 0
		e.bus = func(context.Context, string, dbus.Flags, ...any) *dbus.Call {
			checks++
			return &dbus.Call{Body: []any{checks != goneAt}}
		}
		if goneAt == 2 {
			e.policy = func(_ context.Context, _ string, _ dbus.Flags, args ...any) *dbus.Call {
				interactive := args[3] == uint32(1)
				return testDecision(interactive, !interactive, nil)
			}
		}
		if e.Pause(testSender, pauseMessage(300), 300) == nil || checks != goneAt {
			t.Fatal("missing owner check")
		}
	}
}

func TestLukisaOSPauseCancellation(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"stop", "disconnect", "deadline"} {
		t.Run(reason, func(t *testing.T) {
			e := testPauseEndpoint(t)
			if reason == "deadline" {
				ctx, cancel := context.WithTimeout(e.ctx, 200*time.Millisecond)
				defer cancel()
				e.ctx = ctx
			}
			asked := make(chan struct{})
			finished := make(chan *dbus.Error, 1)
			var id string
			canceled := false
			e.policy = func(ctx context.Context, method string, _ dbus.Flags, args ...any) *dbus.Call {
				switch method {
				case "org.freedesktop.PolicyKit1.Authority.CheckAuthorization":
					if args[3] == uint32(0) {
						return testDecision(false, true, nil)
					}
					id = args[4].(string)
					close(asked)
					<-ctx.Done()
					// A late positive reply must not outlive the sender or the service.
					return testDecision(true, false, nil)
				case "org.freedesktop.PolicyKit1.Authority.CancelCheckAuthorization":
					canceled = ctx.Err() == nil && id != "" && args[0] == id
					return &dbus.Call{}
				}
				t.Error("unrecognized method")
				return &dbus.Call{}
			}
			go func() { finished <- e.Pause(testSender, pauseMessage(300), 300) }()
			select {
			case <-asked:
			case <-time.After(2 * time.Second):
				t.Fatal("no question")
			}
			if e.Pause(testSender, pauseMessage(900), 900) == nil {
				t.Fatal("parallel request")
			}
			msg := pauseMessage(0)
			msg.Body = nil
			e.disable = func(func() bool) error { t.Error("gleichzeitiges Ausschalten"); return nil }
			if e.Disable(testSender, msg) == nil {
				t.Fatal("Ausschalten trotz offener Rückfrage")
			}
			e.resume = func(func() bool) error { t.Error("gleichzeitiges Fortsetzen"); return nil }
			if e.Resume(testSender, msg) == nil {
				t.Fatal("Fortsetzen trotz offener Rückfrage")
			}
			switch reason {
			case "stop":
				c := &Control{}
				c.pauseAuthorization.stop = e.state.stop
				c.stopPauseAuthorization()
			case "disconnect":
				e.state.senderGone(&dbus.Signal{Sender: "org.freedesktop.DBus", Name: "org.freedesktop.DBus.NameOwnerChanged", Body: []any{string(testSender), string(testSender), ""}})
			}
			select {
			case err := <-finished:
				if err == nil || !canceled {
					t.Fatal("stale authorization or missing cancellation")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("blocked cancellation")
			}
		})
	}
}

// Eine stille Erlaubnis ist keine frische Bestätigung, auch ohne temporäre ID.
func TestLukisaOSPauseRejectsImplicitGrant(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		decision *dbus.Call
	}{
		{"pauschal", testDecision(true, false, nil)},
		{"gespeichert", testDecision(true, false, map[string]string{"polkit.temporary_authorization_id": "TEST"})},
		{"Challenge mit Speicherung", testDecision(false, true, map[string]string{"polkit.retains_authorization_after_challenge": "1"})},
		{"Speicherung beim Erfolg", testDecision(true, false, map[string]string{"polkit.retains_authorization_after_challenge": "1"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := testPauseEndpoint(t)
			e.policy = func(_ context.Context, _ string, _ dbus.Flags, args ...any) *dbus.Call {
				if args[3] != uint32(0) {
					t.Error("ausdrückliche Rückfrage war nicht erforderlich")
				}
				return tc.decision
			}
			if e.Pause(testSender, pauseMessage(300), 300) == nil {
				t.Fatal("unbestätigte Pause")
			}
		})
	}
}

// Eine während des Dialogs hinzugekommene Pauschalregel oder temporäre
// Berechtigung muss noch vor der Ausführung auffallen.
func TestLukisaOSDisableAndResumeFreshAuthorization(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                  string
		before, dialog, after *dbus.Call
		steps                 int
		enabled               bool
	}{
		{"pauschal", testDecision(true, false, nil), nil, nil, 1, false},
		{"gespeicherte Rechte", testDecision(false, true, map[string]string{"polkit.retains_authorization_after_challenge": "1"}), nil, nil, 1, false},
		{"abgelehnt", nil, testDecision(false, false, nil), nil, 2, false},
		{"vermerkt", nil, testDecision(true, false, map[string]string{"polkit.retains_authorization_after_challenge": "1"}), nil, 2, false},
		{"nachträglich pauschal", nil, nil, testDecision(true, false, nil), 3, false},
		{"nachträglich gespeichert", nil, nil, testDecision(false, true, map[string]string{"polkit.retains_authorization_after_challenge": "true"}), 3, false},
		{"erneute Bestätigung erforderlich", nil, nil, nil, 3, true},
	} {
		for _, action := range []string{"disable", "resume"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				e := testPauseEndpoint(t)
				count := 0
				e.policy = func(_ context.Context, _ string, _ dbus.Flags, args ...any) *dbus.Call {
					if count >= 3 || args[1] != "org.lukisaos.firewall."+action || args[3] != []uint32{0, 1, 0}[count] {
						t.Fatal("falsche Aktion oder Reihenfolge")
					}
					result := []*dbus.Call{tc.before, tc.dialog, tc.after}[count]
					count++
					if result != nil {
						return result
					}
					return testDecision(count == 2, count != 2, nil)
				}
				applied := false
				invoke := e.Disable
				apply := func() error { applied = true; return nil }
				if action == "disable" {
					e.disable = func(_ func() bool) error { return apply() }
				} else {
					invoke = e.Resume
					e.resume = func(_ func() bool) error { return apply() }
				}
				msg := pauseMessage(300)
				if invoke(testSender, msg) == nil || count != 0 {
					t.Fatal("unnötige Dauer akzeptiert")
				}
				msg.Body = nil
				if err := invoke(testSender, msg); (err == nil) != tc.enabled || applied != tc.enabled || count != tc.steps {
					t.Fatalf("falsche Entscheidung nach %d Schritten", count)
				}
			})
		}
	}
}

//nolint:paralleltest // Die Filterfreigabe gilt für den ganzen Dienst.
func TestLukisaOSOwnerLostBeforeStateChange(t *testing.T) {
	for _, action := range []string{"pause", "disable", "resume"} {
		t.Run(action, func(t *testing.T) {
			c := newTestControlWithInstance(t)
			defer c.mgr.Cancel()
			defer func() { _ = c.resume() }()
			instance := &testFilterState{}
			c.instance = instance
			if action == "resume" {
				if err := c.disableForTest(); err != nil {
					t.Fatal(err)
				}
			}
			previous := c.pauseInfo
			before := len(instance.changes)
			generation := LocalFilterGeneration()
			e := testPauseEndpoint(t)
			e.apply = c.pauseWithApproval
			e.disable = c.disableWithApproval
			e.resume = c.resumeWithApproval
			calls := 0
			e.bus = func(context.Context, string, dbus.Flags, ...any) *dbus.Call {
				calls++
				// Der Eigentümer verschwindet nach der zweiten Anfrage.
				return &dbus.Call{Body: []any{calls <= 2}}
			}
			e.policy = func(_ context.Context, _ string, _ dbus.Flags, args ...any) *dbus.Call {
				dialog := args[3] == uint32(1)
				return testDecision(dialog, !dialog, nil)
			}
			msg := pauseMessage(300)
			var result *dbus.Error
			switch action {
			case "pause":
				result = e.Pause(testSender, msg, 300)
			case "disable":
				msg.Body = nil
				result = e.Disable(testSender, msg)
			case "resume":
				msg.Body = nil
				result = e.Resume(testSender, msg)
			}
			if result == nil || len(instance.changes) != before ||
				LocalFilterGeneration() != generation || c.pauseInfo != previous {
				t.Fatal("Auftrag ohne Businhaber hat den Filterzustand oder die Verbindungen verändert")
			}
		})
	}
}

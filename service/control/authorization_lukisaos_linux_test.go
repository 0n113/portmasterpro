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
		apply: func(time.Duration) error { t.Error("unexpected pause"); return nil },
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
		if s.Kind != "system-bus-name" || len(s.Details) != 1 || s.Details["name"].Value() != string(testSender) || args[1] != "org.lukisaos.firewall."+actions[len(applied)] || args[3] != uint32(1) {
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
		return testDecision(true, false, map[string]string{})
	}
	endpoint.apply = func(d time.Duration) error { applied = append(applied, d); return nil }
	for i, seconds := range []uint32{300, 900, 3600, 300} {
		if err := endpoint.Pause(testSender, pauseMessage(seconds), seconds); err != nil {
			t.Fatal(err)
		}
		if len(applied) != i+1 || applied[i] != time.Duration(seconds)*time.Second || len(ids) != i+1 {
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
	} {
		e := testPauseEndpoint(t)
		e.policy = func(context.Context, string, dbus.Flags, ...any) *dbus.Call { return answer }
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
			e.policy = func(context.Context, string, dbus.Flags, ...any) *dbus.Call { return testDecision(true, false, nil) }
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

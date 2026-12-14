//go:build lukisaos

package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

//nolint:paralleltest // Uses isolated TEST tokens and restores the globals.
func TestLukisaOSAlwaysChecksProcess(t *testing.T) {
	oldAuth, oldDev := authFn, devMode
	const key = "TEST-client"
	t.Cleanup(func() { authFn, devMode = oldAuth, oldDev; delete(apiKeys, key); delete(sessions, key) })
	calls := 0
	authFn = func(*http.Request, *http.Server) (*AuthToken, error) {
		calls++
		return nil, fmt.Errorf("%wTEST denied", ErrAPIAccessDeniedMessage)
	}
	elevated := &AuthToken{Read: PermitSelf, Write: PermitSelf}
	apiKeys[key] = elevated
	sessions[key] = &session{token: elevated}
	sessions[key].Refresh(sessionCookieTTL)
	for _, mode := range []string{"developer", "token", "session"} {
		devMode = func() bool { return mode == "developer" }
		r := newLocalTestRequest(http.MethodGet, "/api/database/v1", nil)
		if mode == "token" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		if mode == "session" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: key})
		}
		w := httptest.NewRecorder()
		if tok, handled := checkAuth(w, r, true); tok != nil || !handled || w.Code != http.StatusForbidden {
			t.Errorf("%s bypassed live caller check", mode)
		}
	}
	if calls != 3 {
		t.Errorf("caller checks = %d, want 3", calls)
	}
	authFn = func(*http.Request, *http.Server) (*AuthToken, error) {
		return &AuthToken{Read: PermitSelf, Write: NotSupported}, nil
	}
	w := httptest.NewRecorder()
	tok, handled := checkAuth(w, newLocalTestRequest(http.MethodGet, "/api/database/v1", nil), true)
	if handled || tok == nil || tok.Read != PermitSelf || tok.Write != NotSupported || len(w.Result().Cookies()) != 0 {
		t.Error("verified Tauri read failed or issued reusable credentials")
	}
}

// No network socket. Exercise the same database protocol as Tauri.
func TestLukisaOSWebSocketReads(t *testing.T) {
	initTestDatabase(t)
	replies := make(chan string, 10)
	db := CreateDatabaseAPI(func(b []byte) { replies <- string(b) })
	record := &actionTestRecord{Msg: "TEST"}
	record.SetKey("api-test:TEST-read")
	if err := db.db.Put(record); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"create", "update", "insert", "delete", "get"} {
		msg := "TEST|" + cmd + "|api-test:TEST-read"
		if cmd != "delete" && cmd != "get" {
			msg += "|{}"
		}
		db.Handle([]byte(msg))
		select {
		case reply := <-replies:
			expected := "TEST|error|read-only API"
			if cmd == "get" {
				expected = "TEST|ok|api-test:TEST-read|"
			}
			if !strings.HasPrefix(reply, expected) {
				t.Errorf("%s: wrong permission or missing TEST record", cmd)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing TEST reply")
		}
	}
}

func TestLukisaOSLocalAPIHandler(t *testing.T) {
	t.Parallel()
	handler := localAPIHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"} {
		w := httptest.NewRecorder()
		r := newLocalTestRequest(method, "/api/v1/TEST?query=TEST", nil)
		if strings.Contains(requestLogTarget(r), "TEST") {
			t.Fatal("private request target passed to logger")
		}
		handler.ServeHTTP(w, r)
		want := http.StatusForbidden
		if method == "GET" || method == "HEAD" {
			want = http.StatusNoContent
		}
		if w.Code != want {
			t.Errorf("%s: status = %d, want %d", method, w.Code, want)
		}
	}
}

func TestLukisaOSWebSocketSubscriptions(t *testing.T) {
	initTestDatabase(t)
	replies := make(chan string, 10)
	db := CreateDatabaseAPI(func(b []byte) { replies <- string(b) })
	defer close(db.shutdownSignal)
	record := &actionTestRecord{Msg: "TEST"}
	record.SetKey("api-test:TEST-subscription")
	if err := db.db.Put(record); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"query", "qsub", "sub"} {
		db.Handle([]byte(cmd + "|" + cmd + "|query api-test:TEST-subscription"))
		if cmd != "sub" {
			for _, prefix := range []string{"ok|api-test:TEST-subscription|", "done"} {
				select {
				case r := <-replies:
					if !strings.HasPrefix(r, cmd+"|"+prefix) {
						t.Fatalf("%s reply missing %s", cmd, prefix)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("missing TEST reply")
				}
			}
		}
		if cmd == "query" {
			continue
		}
		for _, active := range []bool{true, false} {
			if !active {
				db.Handle([]byte(cmd + "|cancel"))
			}
			until := time.Now().Add(2 * time.Second)
			for {
				db.subsLock.Lock()
				_, present := db.subs[cmd]
				db.subsLock.Unlock()
				if active == present {
					break
				}
				if time.Now().After(until) {
					t.Fatalf("%s subscription state did not change", cmd)
				}
				time.Sleep(time.Millisecond)
			}
		}
	}
}

//nolint:paralleltest // Replaces the authenticator for this local listener fixture.
func TestLukisaOSTauriQueries(t *testing.T) {
	old := authFn
	t.Cleanup(func() { authFn = old })
	permitted := true
	authFn = func(*http.Request, *http.Server) (*AuthToken, error) {
		if !permitted {
			return nil, fmt.Errorf("%wTEST denied", ErrAPIAccessDeniedMessage)
		}
		return &AuthToken{Read: PermitSelf, Write: NotSupported}, nil
	}
	// These four endpoints use POST only to transport their query parameters.
	routes := mux.NewRouter()
	handler := localAPIHandler(&mainHandler{mux: routes})
	for _, path := range []string{"query", "query/batch", "charts/bandwidth", "charts/connection-active", "history/clear", "history/cleanup", "query/other"} {
		target := apiV1Path + "netquery/" + path
		routes.Handle(target, &testAuthHandler{Read: NotSupported, Write: PermitUser})
		for _, allowed := range []bool{false, true} {
			permitted = allowed
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, newLocalTestRequest(http.MethodPost, target, nil))
			want := http.StatusForbidden
			if allowed && path != "history/clear" && path != "history/cleanup" && path != "query/other" {
				want = http.StatusOK
			}
			if w.Code != want {
				t.Errorf("%s (trusted=%v): status %d, want %d", path, allowed, w.Code, want)
			}
		}
	}
}

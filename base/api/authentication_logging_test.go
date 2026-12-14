package api

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/safing/portmaster/base/log"
)

func TestAPIKeyLogging(t *testing.T) {
	t.Parallel()

	// The logger starts only once. Capture its output in a fresh test process
	// so trace logging and the test credentials cannot affect other tests.
	if os.Getenv("TEST_API_KEY_LOGGING") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAPIKeyLogging$")
		cmd.Env = append(os.Environ(), "TEST_API_KEY_LOGGING=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("authentication log test failed: %v", err)
		}
		if bytes.Contains(out, []byte("TEST")) {
			t.Error("authentication logs contain credential data")
		}
		for _, message := range []string{"API key", "session cookie", "unsupported", "authenticator failed"} {
			if !bytes.Contains(out, []byte(message)) {
				t.Errorf("missing diagnostic for %s", message)
			}
		}
		return
	}

	if err := log.Start("trace", true, ""); err != nil {
		t.Fatal(err)
	}
	defer log.Shutdown()

	configuredAPIKeys = func() []string {
		return []string{
			"TEST%zz", "?read=TEST", "TEST?read=TEST", "TEST?write=TEST",
			"TEST?expires=TEST", "TEST-valid?read=user&write=admin",
		}
	}
	updateAPIKeys()
	r := newLocalTestRequest(http.MethodGet, "/", nil)
	for _, header := range []string{"Bearer TEST-unknown", "Bearer TEST", "TEST-scheme"} {
		r.Header.Set("Authorization", header)
		if checkAPIKey(r) != nil {
			t.Fatal("accepted unknown key")
		}
	}
	r.SetBasicAuth("TEST", "unknown")
	if checkAPIKey(r) != nil {
		t.Fatal("accepted unknown basic credentials")
	}
	authFn = func(*http.Request, *http.Server) (*AuthToken, error) {
		return nil, errors.New("TEST-credential in error")
	}
	w := httptest.NewRecorder()
	if token, handled := checkAuth(w, r, true); token != nil || !handled || w.Code != http.StatusInternalServerError {
		t.Fatal("unexpected response to authenticator error")
	}
	r.Header.Set("Authorization", "Bearer TEST-valid")
	token := checkAPIKey(r)
	if token == nil || token.Read != PermitUser || token.Write != PermitAdmin {
		t.Fatal("unexpected permissions for valid key")
	}

	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "TEST-cookie"})
	if checkSessionCookie(r) != nil {
		t.Fatal("accepted unknown session")
	}
	sess := &session{token: token}
	sessions["TEST-cookie"] = sess
	if checkSessionCookie(r) != nil {
		t.Fatal("accepted expired session")
	}
	sess.Refresh(sessionCookieTTL)
	if checkSessionCookie(r) != token {
		t.Fatal("rejected valid session")
	}
}

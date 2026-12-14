package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/gorilla/mux"

	"github.com/safing/portmaster/base/log"
)

type panicRequestHandler struct{ testAuthHandler }

func (*panicRequestHandler) ServeHTTP(http.ResponseWriter, *http.Request) {
	panic("TEST-PANIC")
}

func TestAPIRequestLogging(t *testing.T) {
	t.Parallel()

	// Den globalen Logger wie in TestAPIKeyLogging in einem eigenen Prozess prüfen.
	if os.Getenv("TEST_API_REQUEST_LOGGING") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAPIRequestLogging$")
		cmd.Env = append(os.Environ(), "TEST_API_REQUEST_LOGGING=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Prüfprozess für das HTTP-Protokoll fehlgeschlagen: %v", err)
		}
		for _, marker := range []string{"HOST", "ORIGIN", "PARSE", "PATH", "QUERY", "METHOD", "SOURCE", "PANIC", "CLIENT", "LOGGER"} {
			if bytes.Contains(out, []byte("TEST-"+marker)) {
				t.Errorf("HTTP-Protokoll enthält Eingabedaten der Klasse %s", marker)
			}
		}
		for _, class := range []string{"foreign Host header", "invalid Origin header", "Origin and Host do not match", "handler panic"} {
			if !bytes.Contains(out, []byte(class)) {
				t.Errorf("Fehlerklasse fehlt im HTTP-Protokoll: %s", class)
			}
		}
		return
	}

	if err := log.Start("trace", true, ""); err != nil {
		t.Fatal(err)
	}
	defer log.Shutdown()

	routes := mux.NewRouter()
	routes.Handle("/TEST-PATH", &panicRequestHandler{testAuthHandler{Read: PermitAnyone}})
	handler := &mainHandler{mux: routes}
	for _, origin := range []string{"", "https://TEST-PARSE.invalid/%zz", "https://TEST-ORIGIN.invalid"} {
		r := newLocalTestRequest("TEST-METHOD", "/TEST-PATH?q=TEST-QUERY", nil)
		r.RemoteAddr = "TEST-SOURCE"
		if origin == "" {
			r.Host = "TEST-HOST.invalid"
		} else {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("Ungültige Anfrage ergab Status %d", w.Code)
		}
	}
	w := httptest.NewRecorder()
	r := newLocalTestRequest(http.MethodGet, "/TEST-PATH?q=TEST-QUERY", nil)
	r.RemoteAddr = "TEST-CLIENT"
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("Fehler im Handler ergab Status %d", w.Code)
	}

	r.RemoteAddr = "TEST-LOGGER"
	RequestLogger(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(httptest.NewRecorder(), r)
}

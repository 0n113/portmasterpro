//go:build linux && lukisaos

package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/safing/portmaster/base/api"
)

func TestLukisaOSAppAuthDenied(t *testing.T) {
	t.Parallel()

	endpoint := &api.Endpoint{
		Path: "app/auth", Read: api.PermitAnyone, ReadMethod: http.MethodGet,
		StructFunc: authorizeApp,
	}
	for _, token := range []*api.AuthToken{
		{Read: api.PermitAnyone, Write: api.PermitAnyone},
		{Read: api.PermitSelf, Write: api.NotSupported},
	} {
		for _, query := range []string{"", "?app-name=TEST&read=user&write=admin&ttl=1h"} {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/app/auth"+query, nil)
			// Auch der alte Pfad darf im Test keine echte Prozesssuche starten.
			r.RemoteAddr = "TEST"
			ar := &api.Request{Request: r, AuthToken: token, HandlerCache: endpoint}
			w := httptest.NewRecorder()
			endpoint.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), api.RequestContextKey, ar)))
			if w.Code != http.StatusForbidden || w.Body.String() != errAppAccessDenied.Error()+"\n" {
				t.Errorf("GET app/auth mit Leserecht %v: Status %d oder unerwartete Ausgabe", token.Read, w.Code)
			}
		}
	}
}

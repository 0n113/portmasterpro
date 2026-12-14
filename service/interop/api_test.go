package interop

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/safing/portmaster/base/api"
)

type pingCounter struct {
	interopModule
	calls int
}

func (c *pingCounter) PingHandler() error {
	c.calls++
	return nil
}

func TestLukisaOSInteropPing(t *testing.T) {
	t.Parallel()

	wantCode, wantCalls := http.StatusOK, 1
	if api.LocalReadsOnly {
		wantCode, wantCalls = http.StatusForbidden, 0
	}
	for _, token := range []*api.AuthToken{
		{Read: api.PermitAnyone, Write: api.PermitAnyone},
		{Read: api.PermitSelf, Write: api.NotSupported},
	} {
		counter := &pingCounter{}
		i := &Interoperability{interopModules: []interopModule{counter}}
		endpoint := &api.Endpoint{
			Path: APIEndpointPing, Read: api.PermitAnyone, ReadMethod: http.MethodGet,
			ActionFunc: i.handlePing,
		}
		r := httptest.NewRequest(http.MethodGet, "/api/v1/"+APIEndpointPing, nil)
		ar := &api.Request{Request: r, AuthToken: token, HandlerCache: endpoint}
		w := httptest.NewRecorder()
		endpoint.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), api.RequestContextKey, ar)))
		if w.Code != wantCode || counter.calls != wantCalls {
			t.Errorf("GET interop/ping mit Leserecht %v: Status %d, Aufrufe %d, erwartet %d und %d",
				token.Read, w.Code, counter.calls, wantCode, wantCalls)
		}
	}
}

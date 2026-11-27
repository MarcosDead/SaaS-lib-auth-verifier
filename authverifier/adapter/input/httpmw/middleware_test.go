package httpmw

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MarcosDead/SaaS-lib-auth-verifier/authverifier/core/domain/model"
)

type verifierStub struct{}

func (verifierStub) Verify(_ context.Context, bearer string) (*model.Claims, error) {
	if bearer == "Bearer ok" {
		return &model.Claims{Subject: "u-1"}, nil
	}
	return nil, errors.New("invalid")
}

func TestRequireAuth(t *testing.T) {
	handler := RequireAuth(verifierStub{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := ClaimsFrom(r.Context())
		_, _ = w.Write([]byte("subject " + claims.Subject))
	}))
	cases := []struct {
		header      string
		status      int
		body        string
		contentType string
	}{
		{"", 401, "{\"message\":\"Invalid token\"}\n", "text/plain; charset=utf-8"},
		{"Bearer bogus", 401, "{\"message\":\"Invalid token\"}\n", "text/plain; charset=utf-8"},
		{"Bearer ok", 200, "subject u-1", "text/plain; charset=utf-8"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.status || rec.Body.String() != tc.body || rec.Header().Get("Content-Type") != tc.contentType {
			t.Fatalf("%q: got %d %q %q", tc.header, rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
		}
	}
}

func TestClaimsFromWithoutMiddleware(t *testing.T) {
	if ClaimsFrom(context.Background()) != nil {
		t.Fatal("sem o middleware não há claims")
	}
}

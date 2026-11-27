package ginmw

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MarcosDead/SaaS-lib-auth-verifier/authverifier/core/domain/model"
	"github.com/gin-gonic/gin"
)

type verifierStub struct{}

func (verifierStub) Verify(_ context.Context, bearer string) (*model.Claims, error) {
	switch bearer {
	case "Bearer admin":
		return &model.Claims{Subject: "u-1", Custom: map[string]any{"roles": []any{"ADMIN"}}}, nil
	case "Bearer plain":
		return &model.Claims{Subject: "u-2"}, nil
	case "Bearer anonymous":
		return &model.Claims{}, nil
	}
	return nil, errors.New("invalid")
}

func (verifierStub) VerifyService(_ context.Context, bearer string) (*model.ServiceClaims, error) {
	if bearer == "Bearer svc" {
		return &model.ServiceClaims{Client: "billing", Scope: "posts:read posts:write"}, nil
	}
	return nil, errors.New("invalid")
}

func serve(t *testing.T, header string, handlers ...gin.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/x", append(handlers, func(c *gin.Context) {
		if service := ServiceClaims(c); service != nil {
			c.String(http.StatusOK, "service "+service.Client)
			return
		}
		c.String(http.StatusOK, "subject "+Subject(c))
	})...)
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestMiddlewareResponses(t *testing.T) {
	verifier := verifierStub{}
	cases := []struct {
		name     string
		header   string
		handlers []gin.HandlerFunc
		status   int
		body     string
	}{
		{"auth sem token", "", []gin.HandlerFunc{RequireAuth(verifier)}, 401, `{"message":"Invalid token"}`},
		{"auth token inválido", "Bearer bogus", []gin.HandlerFunc{RequireAuth(verifier)}, 401, `{"message":"Invalid token"}`},
		{"auth token válido", "Bearer plain", []gin.HandlerFunc{RequireAuth(verifier)}, 200, "subject u-2"},
		{"papel sem auth", "Bearer admin", []gin.HandlerFunc{RequireRole("ADMIN")}, 401, `{"message":"Invalid token"}`},
		{"papel sem subject", "Bearer anonymous", []gin.HandlerFunc{RequireAuth(verifier), RequireRole("ADMIN")}, 401, `{"message":"Invalid token"}`},
		{"papel ausente", "Bearer plain", []gin.HandlerFunc{RequireAuth(verifier), RequireRole("ADMIN")}, 403, `{"message":"Insufficient role"}`},
		{"papel presente", "Bearer admin", []gin.HandlerFunc{RequireAuth(verifier), RequireRole("ADMIN")}, 200, "subject u-1"},
		{"qualquer papel", "Bearer admin", []gin.HandlerFunc{RequireAuth(verifier), RequireAnyRole("OWNER", "ADMIN")}, 200, "subject u-1"},
		{"escopo token inválido", "Bearer plain", []gin.HandlerFunc{RequireServiceScope(verifier, "posts:read")}, 401, `{"message":"Invalid token"}`},
		{"escopo ausente", "Bearer svc", []gin.HandlerFunc{RequireServiceScope(verifier, "posts:delete")}, 403, `{"message":"Forbidden"}`},
		{"escopo presente", "Bearer svc", []gin.HandlerFunc{RequireServiceScope(verifier, "posts:write")}, 200, "service billing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := serve(t, tc.header, tc.handlers...)
			if rec.Code != tc.status || rec.Body.String() != tc.body {
				t.Fatalf("got %d %q, want %d %q", rec.Code, rec.Body.String(), tc.status, tc.body)
			}
		})
	}
}

func TestClaimsAbsentOutsideTheChain(t *testing.T) {
	rec := serve(t, "Bearer plain")
	if rec.Body.String() != "subject " {
		t.Fatalf("sem RequireAuth não há claims; got %q", rec.Body.String())
	}
}

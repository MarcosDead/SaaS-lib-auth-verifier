package jwks

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func okpKey(t *testing.T, kid string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"kid":%q,"kty":"OKP","crv":"Ed25519","x":%q,"use":"sig","alg":"EdDSA"}`, kid, b64(pub))
}

func rsaKey(t *testing.T, kid string, bits int, use string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	e := big.NewInt(int64(key.E)).Bytes()
	return fmt.Sprintf(`{"kid":%q,"kty":"RSA","n":%q,"e":%q,"use":%q,"alg":"RS256"}`, kid, b64(key.N.Bytes()), b64(e), use)
}

// jwksServer serve a resposta da vez e guarda o If-None-Match recebido.
type jwksServer struct {
	mu          sync.Mutex
	status      int
	body        string
	etag        string
	ifNoneMatch []string
}

func (s *jwksServer) set(status int, body, etag string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body, s.etag = status, body, etag
}

func (s *jwksServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ifNoneMatch = append(s.ifNoneMatch, r.Header.Get("If-None-Match"))
	if s.etag != "" {
		w.Header().Set("ETag", s.etag)
	}
	w.WriteHeader(s.status)
	_, _ = w.Write([]byte(s.body))
}

func newTestClient(t *testing.T, server *jwksServer, maxBytes int64) *Client {
	t.Helper()
	ts := httptest.NewServer(server)
	t.Cleanup(ts.Close)
	client, err := NewClient(Config{URI: ts.URL, AllowInsecureHTTP: true, MaxResponseBytes: maxBytes})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func hasKey(c *Client, kid string) bool {
	_, ok := c.snap.Load().keys[kid]
	return ok
}

func TestFetchKeepsOnlyUsableSigningKeys(t *testing.T) {
	server := &jwksServer{}
	keys := []string{
		okpKey(t, "okp"),
		rsaKey(t, "rsa", 2048, "sig"),
		rsaKey(t, "weak", 1024, "sig"),
		rsaKey(t, "enc", 2048, "enc"),
		`{"kid":"ec","kty":"EC","crv":"P-256","x":"AA","use":"sig"}`,
		`{"kid":"badcrv","kty":"OKP","crv":"X25519","x":"AA"}`,
		`{"kid":"short","kty":"OKP","crv":"Ed25519","x":"AAAA"}`,
		`{"kid":"badx","kty":"OKP","crv":"Ed25519","x":"***"}`,
		`{"kid":"badn","kty":"RSA","n":"***","e":"AQAB"}`,
	}
	server.set(http.StatusOK, `{"keys":[`+strings.Join(keys, ",")+`]}`, `"v1"`)
	client := newTestClient(t, server, 0)

	if err := client.fetch(context.Background()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	for kid, want := range map[string]bool{"okp": true, "rsa": true, "weak": false, "enc": false, "ec": false, "badcrv": false, "short": false, "badx": false, "badn": false} {
		if hasKey(client, kid) != want {
			t.Errorf("kid %s: carregada=%v, esperado %v", kid, !want, want)
		}
	}
	if client.snap.Load().etag != `"v1"` {
		t.Fatalf("etag = %q", client.snap.Load().etag)
	}
}

func TestFetchFailuresKeepTheCurrentCache(t *testing.T) {
	server := &jwksServer{}
	server.set(http.StatusOK, `{"keys":[`+okpKey(t, "okp")+`]}`, `"v1"`)
	client := newTestClient(t, server, 4096)
	if err := client.fetch(context.Background()); err != nil {
		t.Fatalf("warm-up: %v", err)
	}

	cases := []struct {
		name   string
		status int
		body   string
		err    string
	}{
		{"não modificado", http.StatusNotModified, "", ""},
		{"status de erro", http.StatusInternalServerError, "boom", "JWKS endpoint returned status 500"},
		{"corpo grande demais", http.StatusOK, `{"keys":[],"pad":"` + strings.Repeat("x", 5000) + `"}`, "JWKS response exceeds 4096 bytes"},
		{"json inválido", http.StatusOK, `{"keys":`, "decoding JWKS: "},
		{"sem chave utilizável", http.StatusOK, `{"keys":[{"kid":"ec","kty":"EC"}]}`, "JWKS contained no usable signing keys"},
		{"lista vazia", http.StatusOK, `{"keys":[]}`, "JWKS contained no usable signing keys"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server.set(tc.status, tc.body, "")
			err := client.fetch(context.Background())
			switch {
			case tc.err == "" && err != nil:
				t.Fatalf("erro inesperado: %v", err)
			case tc.err != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.err)):
				t.Fatalf("erro = %v, esperado prefixo %q", err, tc.err)
			}
			if !hasKey(client, "okp") || client.snap.Load().etag != `"v1"` {
				t.Fatal("o cache bom foi descartado")
			}
		})
	}

	server.mu.Lock()
	defer server.mu.Unlock()
	if server.ifNoneMatch[0] != "" || server.ifNoneMatch[1] != `"v1"` {
		t.Fatalf("If-None-Match enviados: %q", server.ifNoneMatch)
	}
}

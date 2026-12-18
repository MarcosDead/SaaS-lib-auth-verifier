package tokencache

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/MarcosDead/SaaS-lib-auth-verifier/authverifier/adapter/output/jwtdecoder"
	"github.com/MarcosDead/SaaS-lib-auth-verifier/authverifier/core/port/output"
	"github.com/golang-jwt/jwt/v5"
)

type staticKey struct{ public ed25519.PublicKey }

func (k staticKey) PublicKey(context.Context, string) (crypto.PublicKey, error) { return k.public, nil }

// BenchmarkDecodeSameToken compara a verificação completa (assinatura Ed25519 +
// parse das claims) com a leitura do cache, para o token de uma sessão que faz
// várias requisições.
func BenchmarkDecodeSameToken(b *testing.B) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"sub": "user-1", "iss": "bench", "aud": "saas-api", "exp": time.Now().Add(time.Hour).Unix(),
		"type_user": "PF", "email": "a@b.com", "realm_access": map[string]any{"roles": []string{"user"}},
	})
	token.Header["kid"] = "k1"
	raw, err := token.SignedString(private)
	if err != nil {
		b.Fatal(err)
	}
	decoder := jwtdecoder.New(staticKey{public}, jwtdecoder.Config{Issuer: "bench", Audience: "saas-api", Algorithms: []string{"EdDSA"}})
	bearer := "Bearer " + raw

	for _, bench := range []struct {
		name    string
		decoder output.TokenDecoder
	}{
		{name: "sem cache", decoder: decoder},
		{name: "com cache", decoder: NewVerifiedTokenCache(decoder, Config{})},
	} {
		b.Run(bench.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := bench.decoder.Decode(context.Background(), bearer); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

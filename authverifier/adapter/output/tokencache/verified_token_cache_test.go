package tokencache

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/MarcosDead/SaaS-lib-auth-verifier/authverifier/core/domain/model"
)

var errRejected = errors.New("token recusado")

// fakeDecoder conta as verificações e devolve as claims de cada token conhecido.
type fakeDecoder struct {
	mu     sync.Mutex
	calls  int
	claims map[string]*model.Claims
}

func (f *fakeDecoder) Decode(_ context.Context, rawToken string) (*model.Claims, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	claims, ok := f.claims[rawToken]
	if !ok {
		return nil, errRejected
	}
	return claims, nil
}

func (f *fakeDecoder) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

var start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func newCache(t *testing.T, cfg Config, tokens map[string]time.Time) (*VerifiedTokenCache, *fakeDecoder, *time.Time) {
	t.Helper()
	fake := &fakeDecoder{claims: map[string]*model.Claims{}}
	for token, expiresAt := range tokens {
		fake.claims[token] = &model.Claims{
			Subject: "user-" + token, Audience: []string{"saas-api"}, ExpiresAt: expiresAt,
			Custom: map[string]any{"type_user": "PF"},
		}
	}
	cache := NewVerifiedTokenCache(fake, cfg)
	now := start
	cache.now = func() time.Time { return now }
	return cache, fake, &now
}

func decode(t *testing.T, cache *VerifiedTokenCache, token string) *model.Claims {
	t.Helper()
	claims, err := cache.Decode(context.Background(), token)
	if err != nil {
		t.Fatalf("Decode(%s): %v", token, err)
	}
	return claims
}

func TestVerifiedTokenIsReusedUntilTheTTL(t *testing.T) {
	cache, fake, now := newCache(t, Config{TTL: time.Minute}, map[string]time.Time{"a": start.Add(5 * time.Minute)})

	decode(t, cache, "a")
	*now = start.Add(59 * time.Second)
	if claims := decode(t, cache, "a"); claims.Subject != "user-a" {
		t.Errorf("subject = %q", claims.Subject)
	}
	if fake.callCount() != 1 {
		t.Fatalf("verificações dentro do TTL = %d, esperado 1", fake.callCount())
	}

	*now = start.Add(time.Minute)
	decode(t, cache, "a")
	if fake.callCount() != 2 {
		t.Errorf("verificações depois do TTL = %d, esperado 2", fake.callCount())
	}
}

// O exp manda quando vem antes do TTL: depois dele a chamada volta ao decoder,
// que decide com o leeway. O cache não estende a vida do token.
func TestVerifiedTokenIsNotReusedAfterItsExpiry(t *testing.T) {
	cache, fake, now := newCache(t, Config{TTL: time.Minute}, map[string]time.Time{"a": start.Add(10 * time.Second)})

	decode(t, cache, "a")
	*now = start.Add(10 * time.Second)
	decode(t, cache, "a")
	if fake.callCount() != 2 {
		t.Errorf("verificações = %d, esperado 2 (o exp vence antes do TTL)", fake.callCount())
	}
}

func TestRejectedTokenIsNeverCached(t *testing.T) {
	cache, fake, _ := newCache(t, Config{}, nil)

	for range 2 {
		if _, err := cache.Decode(context.Background(), "forjado"); !errors.Is(err, errRejected) {
			t.Fatalf("erro = %v, esperado o do decoder", err)
		}
	}
	if fake.callCount() != 2 {
		t.Errorf("verificações = %d, esperado 2 (recusa não entra no cache)", fake.callCount())
	}
}

func TestEachCallGetsItsOwnClaims(t *testing.T) {
	cache, _, _ := newCache(t, Config{}, map[string]time.Time{"a": start.Add(time.Hour)})

	first := decode(t, cache, "a")
	first.Custom["type_user"] = "PJ"
	first.Audience[0] = "outra"

	second := decode(t, cache, "a")
	if second.String("type_user") != "PF" || second.Audience[0] != "saas-api" {
		t.Errorf("alteração de uma chamada vazou para a outra: %+v", second)
	}
}

// Cheio de tokens ainda válidos, o cache recomeça vazio em vez de crescer: o
// limite de memória vale mesmo com mais sessões que entradas.
func TestFullCacheDropsExpiredThenStartsOver(t *testing.T) {
	tokens := map[string]time.Time{"a": start.Add(time.Second), "b": start.Add(time.Hour), "c": start.Add(time.Hour)}
	cache, fake, now := newCache(t, Config{TTL: time.Hour, MaxEntries: 2}, tokens)

	decode(t, cache, "a")
	decode(t, cache, "b")
	*now = start.Add(2 * time.Second)
	decode(t, cache, "c") // "a" expirou: sai e abre espaço
	decode(t, cache, "b")
	if fake.callCount() != 3 {
		t.Fatalf("verificações = %d, esperado 3 (b continua no cache)", fake.callCount())
	}
	if len(cache.tokens) != 2 {
		t.Fatalf("entradas = %d, esperado 2", len(cache.tokens))
	}

	tokens["d"] = start.Add(time.Hour)
	fake.claims["d"] = &model.Claims{Subject: "user-d", ExpiresAt: tokens["d"]}
	decode(t, cache, "d")
	if len(cache.tokens) != 1 {
		t.Errorf("entradas = %d, esperado recomeçar só com d", len(cache.tokens))
	}
}

func TestConcurrentDecodesShareTheCache(t *testing.T) {
	cache, fake, _ := newCache(t, Config{}, map[string]time.Time{"a": start.Add(time.Hour)})
	decode(t, cache, "a")

	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if claims, err := cache.Decode(context.Background(), "a"); err != nil || claims.Subject != "user-a" {
				t.Errorf("Decode concorrente: %v, %v", claims, err)
			}
		})
	}
	wg.Wait()
	if fake.callCount() != 1 {
		t.Errorf("verificações = %d, esperado 1", fake.callCount())
	}
}

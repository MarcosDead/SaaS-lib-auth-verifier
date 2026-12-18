// Package tokencache guarda, por pouco tempo, as claims de tokens que já
// passaram na verificação, para a mesma sessão não pagar a assinatura e o parse
// do JWT a cada requisição.
package tokencache

import (
	"context"
	"crypto/sha256"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/MarcosDead/SaaS-lib-auth-verifier/authverifier/core/domain/model"
	"github.com/MarcosDead/SaaS-lib-auth-verifier/authverifier/core/port/output"
)

const (
	// DefaultTTL limita quanto tempo um token fica aceito sem nova verificação.
	// A remoção de uma chave do JWKS já leva até o refresh do cliente (5 min)
	// para valer; com 1 min o cache não alarga essa janela.
	DefaultTTL = time.Minute
	// DefaultMaxEntries comporta milhares de sessões ativas por réplica com
	// poucos MB: a chave é o hash do token, não o token.
	DefaultMaxEntries = 10000
)

// Config parametriza o cache. Zero em um campo usa o default dele.
type Config struct {
	TTL        time.Duration
	MaxEntries int
}

type verifiedToken struct {
	claims    *model.Claims
	expiresAt time.Time
}

// VerifiedTokenCache decora o TokenDecoder: o token aceito fica guardado até o
// menor entre o exp dele e o TTL, e só sucesso entra no cache. Depois do exp a
// chamada volta ao decoder, que aplica o leeway; o cache nunca aceita um token
// que o decoder recusaria naquele instante, salvo a chave removida do JWKS
// dentro do TTL, como já acontece até o próximo refresh das chaves.
type VerifiedTokenCache struct {
	inner      output.TokenDecoder
	ttl        time.Duration
	maxEntries int
	now        func() time.Time

	mu     sync.RWMutex
	tokens map[[sha256.Size]byte]verifiedToken
}

var _ output.TokenDecoder = (*VerifiedTokenCache)(nil)

func NewVerifiedTokenCache(inner output.TokenDecoder, cfg Config) *VerifiedTokenCache {
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultMaxEntries
	}
	return &VerifiedTokenCache{
		inner: inner, ttl: cfg.TTL, maxEntries: cfg.MaxEntries, now: time.Now,
		tokens: make(map[[sha256.Size]byte]verifiedToken),
	}
}

func (c *VerifiedTokenCache) Decode(ctx context.Context, rawToken string) (*model.Claims, error) {
	key := sha256.Sum256([]byte(rawToken))
	now := c.now()
	if claims, ok := c.lookup(key, now); ok {
		return claims, nil
	}

	claims, err := c.inner.Decode(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	c.store(key, claims, now)
	return copyClaims(claims), nil
}

func (c *VerifiedTokenCache) lookup(key [sha256.Size]byte, now time.Time) (*model.Claims, bool) {
	c.mu.RLock()
	token, ok := c.tokens[key]
	c.mu.RUnlock()
	if !ok || !now.Before(token.expiresAt) {
		return nil, false
	}
	return copyClaims(token.claims), true
}

func (c *VerifiedTokenCache) store(key [sha256.Size]byte, claims *model.Claims, now time.Time) {
	expiresAt := now.Add(c.ttl)
	if claims.ExpiresAt.Before(expiresAt) {
		expiresAt = claims.ExpiresAt
	}
	if !now.Before(expiresAt) {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.tokens) >= c.maxEntries {
		c.dropExpired(now)
	}
	// Cheio só de tokens válidos: recomeça vazio. Custo constante por inserção,
	// e o pior caso é voltar a verificar cada sessão uma vez.
	if len(c.tokens) >= c.maxEntries {
		clear(c.tokens)
	}
	c.tokens[key] = verifiedToken{claims: claims, expiresAt: expiresAt}
}

func (c *VerifiedTokenCache) dropExpired(now time.Time) {
	for key, token := range c.tokens {
		if !now.Before(token.expiresAt) {
			delete(c.tokens, key)
		}
	}
}

// copyClaims entrega a cada chamada a própria cópia do que é mutável no topo
// (Audience e Custom): várias requisições recebem as claims do mesmo token, e
// uma que alterasse a sua mudaria a das outras.
func copyClaims(claims *model.Claims) *model.Claims {
	copied := *claims
	copied.Audience = slices.Clone(claims.Audience)
	copied.Custom = maps.Clone(claims.Custom)
	return &copied
}

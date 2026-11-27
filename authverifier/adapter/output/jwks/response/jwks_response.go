package response

// JWKSResponse é o documento retornado pelo jwks_uri do issuer.
type JWKSResponse struct {
	Keys []JWKResponse `json:"keys"`
}

// JWKResponse é uma chave pública no formato JSON Web Key. A lib consome chaves
// de assinatura Ed25519 (OKP) e RSA.
type JWKResponse struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	N   string `json:"n"`
	E   string `json:"e"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

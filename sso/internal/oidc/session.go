package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/token/jwt"
)

// Session — сессия fosite: ID token (openid.DefaultSession) плюс claims для JWT access token.
type Session struct {
	*openid.DefaultSession
	JWTClaims *jwt.JWTClaims `json:"jwt_claims"`
	JWTHeader *jwt.Headers   `json:"jwt_header"`
}

func (s *Session) GetJWTClaims() jwt.JWTClaimsContainer {
	if s.JWTClaims == nil {
		s.JWTClaims = &jwt.JWTClaims{}
	}
	return s.JWTClaims
}

func (s *Session) GetJWTHeader() *jwt.Headers {
	if s.JWTHeader == nil {
		s.JWTHeader = &jwt.Headers{}
	}
	return s.JWTHeader
}

func (s *Session) Clone() fosite.Session {
	if s == nil {
		return nil
	}
	return &Session{
		DefaultSession: s.DefaultSession.Clone().(*openid.DefaultSession),
		JWTClaims:      cloneClaims(s.JWTClaims),
		JWTHeader:      cloneHeaders(s.JWTHeader),
	}
}

func cloneHeaders(h *jwt.Headers) *jwt.Headers {
	if h == nil {
		return nil
	}
	cp := &jwt.Headers{Extra: map[string]interface{}{}}
	for k, v := range h.Extra {
		cp.Extra[k] = v
	}
	return cp
}

func cloneClaims(c *jwt.JWTClaims) *jwt.JWTClaims {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

// NewSession — пустая сессия для token endpoint (fosite заполнит её из хранилища).
func NewSession() *Session {
	return &Session{
		DefaultSession: &openid.DefaultSession{Claims: &jwt.IDTokenClaims{}, Headers: &jwt.Headers{}},
		JWTClaims:      &jwt.JWTClaims{},
		JWTHeader:      &jwt.Headers{},
	}
}

// secretHasher сравнивает секреты клиентов, хранимые как sha256 (секрет — 32 случайных байта).
type secretHasher struct{}

func (secretHasher) Hash(_ context.Context, data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return h[:], nil
}

func (secretHasher) Compare(_ context.Context, hash, data []byte) error {
	h := sha256.Sum256(data)
	if subtle.ConstantTimeCompare(hash, h[:]) != 1 {
		return errors.New("секрет клиента не совпал")
	}
	return nil
}

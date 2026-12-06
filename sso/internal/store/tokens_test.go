package store

import (
	"context"
	"errors"
	"testing"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/token/jwt"
)

func seedClient(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, err := testPool.Exec(ctx, `INSERT INTO sso_client (client_id, hashed_secret, public) VALUES ('omr-web',$1,false)`, []byte("h")); err != nil {
		t.Fatal(err)
	}
}

func newReq(t *testing.T, s *Store, id string) *fosite.Request {
	t.Helper()
	cl, err := s.GetClient(context.Background(), "omr-web")
	if err != nil {
		t.Fatal(err)
	}
	r := fosite.NewRequest()
	r.ID = id
	r.Client = cl
	r.RequestedScope = fosite.Arguments{"openid", "email"}
	r.GrantedScope = fosite.Arguments{"openid"}
	r.Session = &openid.DefaultSession{Subject: "u1", Claims: &jwt.IDTokenClaims{Subject: "u1"}, Headers: &jwt.Headers{}}
	return r
}

func emptySess() fosite.Session {
	return &openid.DefaultSession{Claims: &jwt.IDTokenClaims{}, Headers: &jwt.Headers{}}
}

func TestAuthorizeCodeOneUse(t *testing.T) {
	s := newTestStore(t)
	seedClient(t)
	ctx := context.Background()
	if err := s.CreateAuthorizeCodeSession(ctx, "sig1", newReq(t, s, "r1")); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAuthorizeCodeSession(ctx, "sig1", emptySess())
	if err != nil || got.GetID() != "r1" || got.GetSession().GetSubject() != "u1" {
		t.Fatalf("get: %v %v", got, err)
	}
	if err := s.InvalidateAuthorizeCodeSession(ctx, "sig1"); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetAuthorizeCodeSession(ctx, "sig1", emptySess())
	if !errors.Is(err, fosite.ErrInvalidatedAuthorizeCode) || got == nil {
		t.Fatalf("ожидалась ErrInvalidatedAuthorizeCode с requester, получено %v %v", got, err)
	}
}

func TestRefreshRotateAndRevoke(t *testing.T) {
	s := newTestStore(t)
	seedClient(t)
	ctx := context.Background()
	if err := s.CreateRefreshTokenSession(ctx, "rt1", "", newReq(t, s, "r1")); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccessTokenSession(ctx, "at1", newReq(t, s, "r1")); err != nil {
		t.Fatal(err)
	}
	if err := s.RotateRefreshToken(ctx, "r1", "rt1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAccessTokenSession(ctx, "at1", emptySess()); !errors.Is(err, fosite.ErrNotFound) {
		t.Fatalf("access после ротации: %v", err)
	}
	if r, err := s.GetRefreshTokenSession(ctx, "rt1", emptySess()); !errors.Is(err, fosite.ErrInactiveToken) || r == nil {
		t.Fatalf("старый refresh должен вернуть ErrInactiveToken с requester: %v %v", r, err)
	}
	if err := s.RevokeAccessToken(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAccessTokenSession(ctx, "at1", emptySess()); !errors.Is(err, fosite.ErrNotFound) {
		t.Fatalf("отозванный access: %v", err)
	}
}

func TestPKCEAndOIDCSessions(t *testing.T) {
	s := newTestStore(t)
	seedClient(t)
	ctx := context.Background()
	if err := s.CreatePKCERequestSession(ctx, "p1", newReq(t, s, "r1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPKCERequestSession(ctx, "p1", emptySess()); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePKCERequestSession(ctx, "p1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPKCERequestSession(ctx, "p1", emptySess()); !errors.Is(err, fosite.ErrNotFound) {
		t.Fatalf("pkce после удаления: %v", err)
	}
	if err := s.CreateOpenIDConnectSession(ctx, "code1", newReq(t, s, "r1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetOpenIDConnectSession(ctx, "code1", newReq(t, s, "x")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOpenIDConnectSession(ctx, "code1"); err != nil {
		t.Fatal(err)
	}
}

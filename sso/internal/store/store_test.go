package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ory/fosite"
)

var testPool *pgxpool.Pool

func TestMain(m *testing.M) {
	url := os.Getenv("SSO_TEST_DATABASE_URL")
	if url == "" {
		os.Stderr.WriteString("SSO_TEST_DATABASE_URL не задан — тесты store пропущены\n")
		os.Exit(0)
	}
	p, err := pgxpool.New(context.Background(), url)
	if err != nil {
		panic(err)
	}
	testPool = p
	code := m.Run()
	p.Close()
	os.Exit(code)
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	_, err := testPool.Exec(ctx, `TRUNCATE sso_client, sso_client_redirect, sso_client_assertion, sso_auth_code,
		sso_access_token, sso_refresh_token, sso_pkce, sso_oidc_request, sso_session, sso_login_token,
		sso_identity, sso_user, sso_consent, sso_audit CASCADE`)
	if err != nil {
		t.Fatal(err)
	}
	return New(testPool, 5*time.Minute, 15*time.Minute, 30*24*time.Hour)
}

func TestGetClient(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	_, err := testPool.Exec(ctx, `INSERT INTO sso_client (client_id, name, hashed_secret, public, scopes)
		VALUES ('omr-web','OMR',$1,false,'openid profile email offline_access')`, []byte("hash"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = testPool.Exec(ctx, `INSERT INTO sso_client_redirect (client_id, uri) VALUES ('omr-web','https://omr.dieza.net/auth/callback')`)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.GetClient(ctx, "omr-web")
	if err != nil {
		t.Fatal(err)
	}
	if c.GetID() != "omr-web" || string(c.GetHashedSecret()) != "hash" || c.IsPublic() {
		t.Fatalf("клиент: %+v", c)
	}
	if r := c.GetRedirectURIs(); len(r) != 1 || r[0] != "https://omr.dieza.net/auth/callback" {
		t.Fatalf("redirect: %v", r)
	}
	if len(c.GetScopes()) != 4 {
		t.Fatalf("scopes: %v", c.GetScopes())
	}
	if _, err := s.GetClient(ctx, "nope"); !errors.Is(err, fosite.ErrNotFound) {
		t.Fatalf("ожидалась ErrNotFound, получено %v", err)
	}
}

func TestClientAssertionJWT(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.ClientAssertionJWTValid(ctx, "j1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClientAssertionJWT(ctx, "j1", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.ClientAssertionJWTValid(ctx, "j1"); !errors.Is(err, fosite.ErrJTIKnown) {
		t.Fatalf("ожидалась ErrJTIKnown, получено %v", err)
	}
}

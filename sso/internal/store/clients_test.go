package store

import (
	"context"
	"crypto/sha256"
	"testing"
)

func TestCreateAndListClients(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	secret, err := s.CreateClient(ctx, ClientSpec{ID: "omr-web", Name: "OMR", Redirects: []string{"https://omr.dieza.net/auth/callback"},
		Scopes: "openid profile email offline_access", Grants: "authorization_code refresh_token"})
	if err != nil || len(secret) < 32 {
		t.Fatalf("secret=%q err=%v", secret, err)
	}
	var hash []byte
	if err := testPool.QueryRow(ctx, `SELECT hashed_secret FROM sso_client WHERE client_id='omr-web'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(secret))
	if string(hash) != string(want[:]) {
		t.Fatal("в БД должен лежать sha256 секрета")
	}
	if _, err := s.CreateClient(ctx, ClientSpec{ID: "omr-web", Redirects: []string{"https://x/cb"}}); err == nil {
		t.Fatal("дубль id должен отклоняться")
	}
	// public: секрета нет
	sec, err := s.CreateClient(ctx, ClientSpec{ID: "omr-ios", Public: true, Redirects: []string{"scoreomr://auth/callback"}})
	if err != nil || sec != "" {
		t.Fatalf("public: secret=%q err=%v", sec, err)
	}
	list, err := s.ListClients(ctx)
	if err != nil || len(list) != 2 || list[0].ID != "omr-ios" || !list[0].Public || list[1].Redirects[0] != "https://omr.dieza.net/auth/callback" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if _, err := s.CreateClient(ctx, ClientSpec{ID: "bad"}); err == nil {
		t.Fatal("без redirect_uri клиент не создаётся")
	}
}

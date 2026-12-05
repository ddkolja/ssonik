package login

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/markbates/goth"

	"dieza.net/sso/internal/config"
)

func ecKeyPEM(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), k
}

func TestAppleClientSecret(t *testing.T) {
	pemStr, key := ecKeyPEM(t)
	cfg := &config.Config{AppleClientID: "net.dieza.sso.web", AppleTeamID: "TEAM123", AppleKeyID: "KEY456", ApplePrivateKeyPEM: pemStr}
	now := time.Now()
	secret, err := AppleClientSecret(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Parse(secret, func(tk *jwt.Token) (any, error) { return &key.PublicKey, nil })
	if err != nil || !tok.Valid {
		t.Fatalf("подпись: %v", err)
	}
	c := tok.Claims.(jwt.MapClaims)
	if c["iss"] != "TEAM123" || c["sub"] != "net.dieza.sso.web" || c["aud"] != "https://appleid.apple.com" {
		t.Fatalf("claims: %v", c)
	}
	if tok.Header["kid"] != "KEY456" || tok.Header["alg"] != "ES256" {
		t.Fatalf("header: %v", tok.Header)
	}
	if exp := int64(c["exp"].(float64)); exp-now.Unix() > 180*24*3600 || exp <= now.Unix() {
		t.Fatalf("exp вне допустимых 6 месяцев Apple: %d", exp-now.Unix())
	}
	// ключ с литеральными \n (так он лежит в .env)
	cfg.ApplePrivateKeyPEM = strings.ReplaceAll(strings.TrimSpace(pemStr), "\n", `\n`)
	if _, err := AppleClientSecret(cfg, now); err != nil {
		t.Fatalf("PEM с \\n: %v", err)
	}
	cfg.ApplePrivateKeyPEM = ""
	if _, err := AppleClientSecret(cfg, now); err == nil {
		t.Fatal("без ключа должна быть ошибка")
	}
}

func TestIdentityFromGoth(t *testing.T) {
	cases := []struct {
		name string
		u    goth.User
		want Identity
	}{
		{"google verified", goth.User{Provider: "google", UserID: "g1", Email: "A@x.com", Name: "A", RawData: map[string]any{"verified_email": true}},
			Identity{Provider: "google", Subject: "g1", Email: "A@x.com", EmailVerified: true, Name: "A"}},
		{"google not verified", goth.User{Provider: "google", UserID: "g2", Email: "a@x.com", RawData: map[string]any{"verified_email": false}},
			Identity{Provider: "google", Subject: "g2", Email: "a@x.com"}},
		{"google без поля — не считаем подтверждённой", goth.User{Provider: "google", UserID: "g3", Email: "a@x.com", RawData: map[string]any{}},
			Identity{Provider: "google", Subject: "g3", Email: "a@x.com"}},
		{"apple обычная почта", goth.User{Provider: "apple", UserID: "ap1", Email: "me@icloud.com"},
			Identity{Provider: "apple", Subject: "ap1", Email: "me@icloud.com", EmailVerified: true}},
		{"apple relay", goth.User{Provider: "apple", UserID: "ap2", Email: "abc@privaterelay.appleid.com"},
			Identity{Provider: "apple", Subject: "ap2", Email: "abc@privaterelay.appleid.com"}},
		{"apple без почты", goth.User{Provider: "apple", UserID: "ap3"}, Identity{Provider: "apple", Subject: "ap3"}},
	}
	for _, c := range cases {
		if got := identityFromGoth(c.u); got != c.want {
			t.Errorf("%s: %+v, ожидалось %+v", c.name, got, c.want)
		}
	}
}

func TestGoogleBeginRedirects(t *testing.T) {
	st := testStore(t)
	cfg := &config.Config{Issuer: "https://sso.dieza.net", PublicURL: "https://sso.dieza.net", GlobalSecret: strings.Repeat("g", 32),
		GoogleClientID: "gid.apps.googleusercontent.com", GoogleClientSecret: "gsecret", SessionTTL: time.Hour}
	h := NewHandler(cfg, st, &fakeMailer{sent: make(chan [2]string, 1)})
	r := chiRouter(h)
	w := httptestRecorder()
	r.ServeHTTP(w, newReq("GET", "/login/google"))
	loc := w.Header().Get("Location")
	if w.Code != 307 && w.Code != 302 || !strings.HasPrefix(loc, "https://accounts.google.com/") ||
		!strings.Contains(loc, "state=") || !strings.Contains(loc, "redirect_uri=https%3A%2F%2Fsso.dieza.net%2Flogin%2Fgoogle%2Fcallback") {
		t.Fatalf("begin: %d %q", w.Code, loc)
	}
	if !strings.Contains(strings.Join(w.Header().Values("Set-Cookie"), ";"), "SameSite=None") {
		t.Fatalf("cookie состояния должна быть SameSite=None: %v", w.Header().Values("Set-Cookie"))
	}
	w = httptestRecorder()
	r.ServeHTTP(w, newReq("GET", "/login"))
	if !strings.Contains(w.Body.String(), `href="/login/google"`) || strings.Contains(w.Body.String(), "/login/apple") {
		t.Fatal("страница: должна быть кнопка Google и не быть Apple")
	}
	// Apple без ключа не включается
	cfg.AppleClientID = "net.dieza.sso.web"
	h2 := NewHandler(cfg, st, &fakeMailer{sent: make(chan [2]string, 1)})
	if h2.apple {
		t.Fatal("Apple без ключа не должен включаться")
	}
}

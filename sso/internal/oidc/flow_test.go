package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dieza.net/sso/internal/config"
	"dieza.net/sso/internal/store"
)

const (
	cbURL    = "https://omr.dieza.net/auth/callback"
	verifier = "v3rifier-v3rifier-v3rifier-v3rifier-v3rifier-0123456789"
)

type env struct {
	srv   *Server
	st    *store.Store
	pool  *pgxpool.Pool
	sess  string
	uid   string
	ts    *httptest.Server
	keys  *Keys
	cfg   *config.Config
	mux   *http.ServeMux
	seedC func(id string, public bool)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("SSO_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSO_TEST_DATABASE_URL не задан")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `TRUNCATE sso_client, sso_client_redirect, sso_auth_code, sso_access_token,
		sso_refresh_token, sso_pkce, sso_oidc_request, sso_session, sso_identity, sso_user CASCADE`); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("secret"))
	seed := func(id string, public bool) {
		hash := h[:]
		if public {
			hash = []byte{}
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sso_client (client_id, name, hashed_secret, public, grant_types, scopes)
			VALUES ($1,$1,$2,$3,'authorization_code refresh_token','openid profile email offline_access')`, id, hash, public); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sso_client_redirect (client_id, uri) VALUES ($1,$2)`, id, cbURL); err != nil {
			t.Fatal(err)
		}
	}
	seed("omr-web", false)
	cfg := &config.Config{
		Issuer: "https://sso.dieza.net", GlobalSecret: strings.Repeat("g", 32),
		AccessTTL: 15 * time.Minute, RefreshTTL: time.Hour, CodeTTL: 5 * time.Minute, IDTokenTTL: 15 * time.Minute, SessionTTL: time.Hour,
	}
	st := store.New(pool, cfg.CodeTTL, cfg.AccessTTL, cfg.RefreshTTL)
	keys, err := LoadOrCreate(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUserWithIdentity(ctx, "email", "a@example.com", "a@example.com", true, "Анна")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(cfg, st, keys)
	return &env{srv: s, st: st, pool: pool, sess: tok, uid: u.Subject, keys: keys, cfg: cfg, seedC: seed}
}

func challenge(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (e *env) authorize(t *testing.T, clientID string, withCookie bool, q url.Values) *httptest.ResponseRecorder {
	t.Helper()
	if q == nil {
		q = url.Values{}
	}
	set := func(k, v string) {
		if q.Get(k) == "" {
			q.Set(k, v)
		}
	}
	set("response_type", "code")
	set("client_id", clientID)
	set("redirect_uri", cbURL)
	set("scope", "openid profile email offline_access")
	set("state", "state-0123456789")
	set("nonce", "nonce-0123456789")
	r := httptest.NewRequest("GET", "/oauth2/auth?"+q.Encode(), nil)
	if withCookie {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: e.sess})
	}
	w := httptest.NewRecorder()
	e.srv.Authorize(w, r)
	return w
}

func TestAuthorizeRequiresEmailForNewUsers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u, err := e.st.CreateUserWithIdentity(ctx, "telegram", "tg-9", "", false, "Без почты")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.sess = tok
	w := e.authorize(t, "omr-web", true, nil)
	loc := w.Header().Get("Location")
	if w.Code != http.StatusFound || !strings.HasPrefix(loc, "/login/email/required?return_to=") {
		t.Fatalf("authorize без почты: %d %q", w.Code, loc)
	}
	// после подтверждения почты выдаётся обычный код
	if err := e.st.AttachEmail(ctx, u.ID, "new@example.com"); err != nil {
		t.Fatal(err)
	}
	w = e.authorize(t, "omr-web", true, nil)
	codeFrom(t, w)
}

func (e *env) token(form url.Values) (*httptest.ResponseRecorder, map[string]any) {
	r := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("omr-web", "secret")
	w := httptest.NewRecorder()
	e.srv.Token(w, r)
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return w, m
}

func codeFrom(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusFound && w.Code != http.StatusSeeOther {
		t.Fatalf("ожидался редирект, получено %d: %s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), cbURL) {
		t.Fatalf("Location: %q", w.Header().Get("Location"))
	}
	if loc.Query().Get("state") != "state-0123456789" {
		t.Fatalf("state: %v", loc.Query())
	}
	c := loc.Query().Get("code")
	if c == "" {
		t.Fatalf("нет code: %v", loc)
	}
	return c
}

func (e *env) exchange(code, ver string) (*httptest.ResponseRecorder, map[string]any) {
	return e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {cbURL}, "code_verifier": {ver}})
}

func TestAuthorizeRedirectsToLoginWithoutSession(t *testing.T) {
	e := newEnv(t)
	w := e.authorize(t, "omr-web", false, url.Values{"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}})
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("%d %q", w.Code, w.Header().Get("Location"))
	}
	rt, _ := url.Parse(w.Header().Get("Location"))
	if got := rt.Query().Get("return_to"); !strings.HasPrefix(got, "/oauth2/auth?") {
		t.Fatalf("return_to: %q", got)
	}
}

func TestCodePKCE(t *testing.T) {
	e := newEnv(t)
	q := url.Values{"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}}
	code := codeFrom(t, e.authorize(t, "omr-web", true, cloneQ(q)))

	// неверный verifier
	if w, m := e.exchange(code, strings.Repeat("x", 50)); w.Code == 200 || m["error"] != "invalid_grant" {
		t.Fatalf("неверный verifier: %d %v", w.Code, m)
	}
	// новый code — корректный обмен
	code = codeFrom(t, e.authorize(t, "omr-web", true, cloneQ(q)))
	w, m := e.exchange(code, verifier)
	if w.Code != 200 {
		t.Fatalf("обмен: %d %s", w.Code, w.Body.String())
	}
	for _, k := range []string{"access_token", "id_token", "refresh_token"} {
		if s, _ := m[k].(string); s == "" {
			t.Fatalf("нет %s: %v", k, m)
		}
	}
	claims := jwtClaims(t, m["id_token"].(string))
	if claims["sub"] != e.uid || claims["email"] != "a@example.com" || claims["email_verified"] != true ||
		claims["name"] != "Анна" || claims["nonce"] != "nonce-0123456789" || claims["iss"] != e.cfg.Issuer {
		t.Fatalf("id_token claims: %v", claims)
	}
	ac := jwtClaims(t, m["access_token"].(string))
	if ac["sub"] != e.uid || ac["iss"] != e.cfg.Issuer || ac["aud"] == nil || !strings.Contains(ac["scope"].(string), "openid") {
		t.Fatalf("access_token claims: %v", ac)
	}

	// повторный обмен того же code
	if w, m := e.exchange(code, verifier); w.Code == 200 || m["error"] != "invalid_grant" {
		t.Fatalf("повторный обмен: %d %v", w.Code, m)
	}
}

func TestRefreshRotation(t *testing.T) {
	e := newEnv(t)
	q := url.Values{"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}}
	code := codeFrom(t, e.authorize(t, "omr-web", true, q))
	_, first := e.exchange(code, verifier)
	rt1 := first["refresh_token"].(string)
	w, second := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt1}})
	if w.Code != 200 || second["refresh_token"] == nil || second["refresh_token"] == rt1 {
		t.Fatalf("refresh: %d %v", w.Code, second)
	}
	if w, m := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt1}}); w.Code == 200 {
		t.Fatalf("старый refresh принят: %v", m)
	}
	// повторное использование старого refresh отзывает и новую цепочку
	if w, m := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {second["refresh_token"].(string)}}); w.Code == 200 {
		t.Fatalf("после reuse новая цепочка должна быть отозвана: %v", m)
	}
}

func TestPublicClientRequiresPKCEAndBadRedirect(t *testing.T) {
	e := newEnv(t)
	e.seedC("omr-ios", true)
	w := e.authorize(t, "omr-ios", true, nil) // без code_challenge
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "error=invalid_request") {
		t.Fatalf("PKCE обязателен: %d %q", w.Code, loc)
	}
	w = e.authorize(t, "omr-web", true, url.Values{"redirect_uri": {"https://evil.example/cb"}})
	if w.Code < 400 || strings.Contains(w.Header().Get("Location"), "evil.example") {
		t.Fatalf("чужой redirect_uri: %d %q", w.Code, w.Header().Get("Location"))
	}
}

func cloneQ(q url.Values) url.Values {
	c := url.Values{}
	for k, v := range q {
		c[k] = append([]string(nil), v...)
	}
	return c
}

func jwtClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("не JWT: %q", tok)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

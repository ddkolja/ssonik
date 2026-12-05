// Package e2e проверяет полный цикл SSO через настоящий HTTP-роутер.
package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v3"
	"github.com/jackc/pgx/v5/pgxpool"

	"dieza.net/sso/internal/config"
	"dieza.net/sso/internal/httpapi"
	"dieza.net/sso/internal/login"
	"dieza.net/sso/internal/oidc"
	"dieza.net/sso/internal/store"
)

type capMailer struct{ ch chan string }

func (c capMailer) Send(_ string, msg []byte) error { c.ch <- string(msg); return nil }

const (
	cb       = "https://omr.dieza.net/auth/callback"
	verifier = "e2e-verifier-e2e-verifier-e2e-verifier-e2e-verifier-0123"
)

func TestE2E(t *testing.T) {
	dsn := os.Getenv("SSO_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSO_TEST_DATABASE_URL не задан")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `TRUNCATE sso_client, sso_client_redirect, sso_auth_code, sso_access_token, sso_refresh_token,
		sso_pkce, sso_oidc_request, sso_session, sso_login_token, sso_identity, sso_user CASCADE`); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Issuer: "https://sso.dieza.net", PublicURL: "https://sso.dieza.net", MailFrom: "no-reply@dieza.net",
		GlobalSecret: strings.Repeat("g", 32), AccessTTL: 15 * time.Minute, RefreshTTL: time.Hour, CodeTTL: 5 * time.Minute,
		IDTokenTTL: 15 * time.Minute, SessionTTL: time.Hour}
	st := store.New(pool, cfg.CodeTTL, cfg.AccessTTL, cfg.RefreshTTL)
	secret, err := st.CreateClient(ctx, store.ClientSpec{ID: "omr-web", Name: "OMR", Redirects: []string{cb}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oidc.LoadOrCreate(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	srv := oidc.NewServer(cfg, st, keys)
	mails := capMailer{ch: make(chan string, 2)}
	lh := login.NewHandler(cfg, st, mails)
	ts := httptest.NewServer(httpapi.New(httpapi.Options{
		OIDC: httpapi.Handlers{Discovery: srv.Discovery, JWKS: srv.JWKS, Authorize: srv.Authorize, Token: srv.Token,
			UserInfo: srv.UserInfo, Revoke: srv.Revoke, Introspect: srv.Introspect, Logout: srv.Logout},
		Mount: func(r chi.Router) { lh.Routes(r) },
	}))
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base, _ := url.Parse(ts.URL)

	challenge := func() string {
		h := sha256.Sum256([]byte(verifier))
		return base64.RawURLEncoding.EncodeToString(h[:])
	}()
	authURL := "/oauth2/auth?" + url.Values{"response_type": {"code"}, "client_id": {"omr-web"}, "redirect_uri": {cb},
		"scope": {"openid profile email offline_access"}, "state": {"s1-0123456789"}, "nonce": {"n1-0123456789"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}}.Encode()

	// 1. без сессии → /login?return_to=...
	resp, err := hc.Get(ts.URL + authURL)
	if err != nil {
		t.Fatal(err)
	}
	loginURL := resp.Header.Get("Location")
	if resp.StatusCode != 302 || !strings.HasPrefix(loginURL, "/login?return_to=") {
		t.Fatalf("шаг 1: %d %q", resp.StatusCode, loginURL)
	}

	// 2. страница входа → csrf, письмо
	resp, _ = hc.Get(ts.URL + loginURL)
	page := readBody(resp)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)[1]
	rt := regexp.MustCompile(`name="return_to" value="([^"]+)"`).FindStringSubmatch(page)[1]
	resp, err = hc.PostForm(ts.URL+"/login/email/send", url.Values{"email": {"e2e@example.com"}, "csrf": {csrf}, "return_to": {html.UnescapeString(rt)}})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("send: %v %v", resp, err)
	}
	var msg string
	select {
	case msg = <-mails.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("нет письма")
	}
	link := regexp.MustCompile(`https://sso\.dieza\.net(/login/email/verify\?[^\s]+)`).FindStringSubmatch(msg)[1]

	// 3. ссылка → подтверждение → сессия → возврат на authorize
	resp, _ = hc.Get(ts.URL + link)
	confirm := readBody(resp)
	lu, _ := url.Parse(link)
	csrf = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(confirm)[1]
	resp, err = hc.PostForm(ts.URL+"/login/email/verify", url.Values{"token": {lu.Query().Get("token")}, "return_to": {lu.Query().Get("return_to")}, "csrf": {csrf}})
	if err != nil || resp.StatusCode != 302 || !strings.HasPrefix(resp.Header.Get("Location"), "/oauth2/auth?") {
		t.Fatalf("verify: %v %v", resp, err)
	}
	if len(jar.Cookies(base)) == 0 {
		t.Fatal("cookie сессии не сохранена")
	}

	// 4. authorize с сессией → code на redirect_uri
	resp, _ = hc.Get(ts.URL + resp.Header.Get("Location"))
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if (resp.StatusCode != 302 && resp.StatusCode != 303) || !strings.HasPrefix(loc.String(), cb) || loc.Query().Get("state") != "s1-0123456789" || loc.Query().Get("code") == "" {
		t.Fatalf("шаг 4: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	code := loc.Query().Get("code")

	// 5. token
	tokenReq := func(form url.Values) (int, map[string]any) {
		r, _ := http.NewRequest("POST", ts.URL+"/oauth2/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("omr-web", secret)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(readBody(resp)), &m)
		return resp.StatusCode, m
	}
	exch := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {cb}, "code_verifier": {verifier}}
	status, tok := tokenReq(exch)
	if status != 200 {
		t.Fatalf("token: %d %v", status, tok)
	}
	idc := claims(t, tok["id_token"].(string))
	if idc["iss"] != cfg.Issuer || idc["nonce"] != "n1-0123456789" || idc["email"] != "e2e@example.com" || idc["email_verified"] != true {
		t.Fatalf("id_token: %v", idc)
	}
	verifySig(t, ts.URL, tok["id_token"].(string))
	verifySig(t, ts.URL, tok["access_token"].(string))

	// 7. refresh: новая пара, старый недействителен
	status, tok2 := tokenReq(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}})
	if status != 200 || tok2["refresh_token"] == tok["refresh_token"] {
		t.Fatalf("refresh: %d %v", status, tok2)
	}
	if status, _ := tokenReq(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}); status == 200 {
		t.Fatal("старый refresh принят")
	}
	// 6. повторный обмен code на отдельном коде: отказ и отзыв выданных по нему токенов
	freshCode := func() string {
		resp, _ := hc.Get(ts.URL + authURL)
		l, _ := url.Parse(resp.Header.Get("Location"))
		return l.Query().Get("code")
	}
	exch.Set("code", freshCode())
	status, victim := tokenReq(exch)
	if status != 200 {
		t.Fatalf("обмен нового кода: %d %v", status, victim)
	}
	if status, m := tokenReq(exch); status != 400 || m["error"] != "invalid_grant" {
		t.Fatalf("повторный обмен: %d %v", status, m)
	}
	if status, _ := tokenReq(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {victim["refresh_token"].(string)}}); status == 200 {
		t.Fatal("токены, выданные по повторно использованному коду, должны быть отозваны")
	}

	// после reuse цепочка отозвана; берём свежий вход для userinfo/revoke
	code2 := func() string {
		resp, _ := hc.Get(ts.URL + authURL)
		l, _ := url.Parse(resp.Header.Get("Location"))
		return l.Query().Get("code")
	}()
	exch.Set("code", code2)
	_, tok3 := tokenReq(exch)
	access := tok3["access_token"].(string)

	// 8. userinfo → revoke → 401
	ui := func() (int, map[string]any) {
		r, _ := http.NewRequest("GET", ts.URL+"/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+access)
		resp, _ := http.DefaultClient.Do(r)
		var m map[string]any
		_ = json.Unmarshal([]byte(readBody(resp)), &m)
		return resp.StatusCode, m
	}
	if s, m := ui(); s != 200 || m["email"] != "e2e@example.com" || m["sub"] == "" {
		t.Fatalf("userinfo: %d %v", s, m)
	}
	rv, _ := http.NewRequest("POST", ts.URL+"/oauth2/revoke", strings.NewReader(url.Values{"token": {access}}.Encode()))
	rv.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rv.SetBasicAuth("omr-web", secret)
	if resp, _ := http.DefaultClient.Do(rv); resp.StatusCode != 200 {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if s, _ := ui(); s != 401 {
		t.Fatalf("userinfo после revoke: %d", s)
	}
}

func readBody(r *http.Response) string {
	defer r.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := r.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			return sb.String()
		}
	}
}

func claims(t *testing.T, tok string) map[string]any {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// verifySig проверяет подпись JWT ключом из JWKS по kid из заголовка (как делает клиент).
func verifySig(t *testing.T, base, tok string) {
	t.Helper()
	resp, err := http.Get(base + "/oauth2/keys")
	if err != nil {
		t.Fatal(err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(readBody(resp)), &set); err != nil {
		t.Fatal(err)
	}
	jws, err := jose.ParseSigned(tok)
	if err != nil {
		t.Fatal(err)
	}
	kid := jws.Signatures[0].Header.KeyID
	keys := set.Key(kid)
	if kid == "" || len(keys) != 1 {
		t.Fatalf("kid %q не найден в JWKS", kid)
	}
	if jws.Signatures[0].Header.Algorithm != "RS256" {
		t.Fatalf("alg=%s", jws.Signatures[0].Header.Algorithm)
	}
	if _, err := jws.Verify(keys[0]); err != nil {
		t.Fatalf("подпись не проверилась: %v", err)
	}
}

package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func (e *env) login(t *testing.T) map[string]any {
	t.Helper()
	q := url.Values{"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}}
	code := codeFrom(t, e.authorize(t, "omr-web", true, q))
	w, m := e.exchange(code, verifier)
	if w.Code != 200 {
		t.Fatalf("обмен: %d %s", w.Code, w.Body.String())
	}
	return m
}

func TestDiscoveryAndJWKS(t *testing.T) {
	e := newEnv(t)
	w := httptest.NewRecorder()
	e.srv.Discovery(w, httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
	var d map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d["issuer"] != "https://sso.dieza.net" || d["jwks_uri"] != "https://sso.dieza.net/oauth2/keys" ||
		d["token_endpoint"] != "https://sso.dieza.net/oauth2/token" || d["end_session_endpoint"] != "https://sso.dieza.net/logout" {
		t.Fatalf("discovery: %v", d)
	}
	w = httptest.NewRecorder()
	e.srv.JWKS(w, httptest.NewRequest("GET", "/oauth2/keys", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), e.keys.KID()) {
		t.Fatalf("jwks: %d %s", w.Code, w.Body.String())
	}
}

func TestUserInfo(t *testing.T) {
	e := newEnv(t)
	m := e.login(t)
	r := httptest.NewRequest("GET", "/userinfo", nil)
	r.Header.Set("Authorization", "Bearer "+m["access_token"].(string))
	w := httptest.NewRecorder()
	e.srv.UserInfo(w, r)
	var u map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &u)
	if w.Code != 200 || u["sub"] != e.uid || u["email"] != "a@example.com" || u["name"] != "Анна" {
		t.Fatalf("userinfo: %d %v", w.Code, u)
	}
	for _, hdr := range []string{"", "Bearer junk"} {
		r := httptest.NewRequest("GET", "/userinfo", nil)
		if hdr != "" {
			r.Header.Set("Authorization", hdr)
		}
		w := httptest.NewRecorder()
		e.srv.UserInfo(w, r)
		if w.Code != 401 || w.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("%q: %d", hdr, w.Code)
		}
	}
}

func TestRevoke(t *testing.T) {
	e := newEnv(t)
	m := e.login(t)
	form := url.Values{"token": {m["refresh_token"].(string)}, "token_type_hint": {"refresh_token"}}
	r := httptest.NewRequest("POST", "/oauth2/revoke", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("omr-web", "secret")
	w := httptest.NewRecorder()
	e.srv.Revoke(w, r)
	if w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	if w, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {m["refresh_token"].(string)}}); w.Code == 200 {
		t.Fatal("отозванный refresh принят")
	}
	// access из того же запроса тоже отозван
	r = httptest.NewRequest("GET", "/userinfo", nil)
	r.Header.Set("Authorization", "Bearer "+m["access_token"].(string))
	w = httptest.NewRecorder()
	e.srv.UserInfo(w, r)
	if w.Code != 401 {
		t.Fatalf("access после revoke: %d", w.Code)
	}
}

func TestIntrospect(t *testing.T) {
	e := newEnv(t)
	m := e.login(t)
	call := func(user, pass string) (int, map[string]any) {
		form := url.Values{"token": {m["access_token"].(string)}}
		r := httptest.NewRequest("POST", "/oauth2/introspect", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth(user, pass)
		w := httptest.NewRecorder()
		e.srv.Introspect(w, r)
		var b map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &b)
		return w.Code, b
	}
	if c, b := call("omr-web", "secret"); c != 200 || b["active"] != true || b["sub"] != e.uid {
		t.Fatalf("introspect: %d %v", c, b)
	}
	if c, b := call("omr-web", "wrong"); c == 200 && b["active"] == true {
		t.Fatalf("неверный секрет клиента: %d %v", c, b)
	}
}

func TestLogout(t *testing.T) {
	e := newEnv(t)
	do := func(target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", target, nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: e.sess})
		w := httptest.NewRecorder()
		e.srv.Logout(w, r)
		return w
	}
	w := do("/logout?post_logout_redirect_uri=" + url.QueryEscape("https://omr.dieza.net/") + "&state=s1")
	if w.Code != 302 || w.Header().Get("Location") != "https://omr.dieza.net/?state=s1" {
		t.Fatalf("logout: %d %q", w.Code, w.Header().Get("Location"))
	}
	if !strings.Contains(w.Header().Get("Set-Cookie"), SessionCookie+"=;") && !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("cookie не сброшена: %q", w.Header().Get("Set-Cookie"))
	}
	if _, _, err := e.st.Session(t.Context(), e.sess); err == nil {
		t.Fatal("сессия в БД должна быть удалена")
	}
	for _, bad := range []string{"https://evil.example/", "http://omr.dieza.net/", "https://dieza.net.evil.com/"} {
		w := do("/logout?post_logout_redirect_uri=" + url.QueryEscape(bad))
		if loc := w.Header().Get("Location"); strings.Contains(loc, "evil") || strings.HasPrefix(loc, "http://") {
			t.Fatalf("небезопасный redirect %q → %q", bad, loc)
		}
	}
	if !allowedLogoutRedirect("scoreomr://auth/logout") || !allowedLogoutRedirect("https://games.dieza.net/x") {
		t.Fatal("разрешённые адреса отклонены")
	}
}

package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func testRouter() http.Handler {
	return New(Options{
		Secure: true,
		OIDC: Handlers{
			Discovery: ok("discovery"), JWKS: ok("jwks"), Authorize: ok("auth"), Token: ok("token"),
			UserInfo: ok("userinfo"), Revoke: ok("revoke"), Introspect: ok("introspect"), Logout: ok("logout"),
		},
		Mount: func(r chi.Router) { r.Post("/login/email/send", ok("sent").ServeHTTP) },
	})
}

func ok(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
}

func TestRouter(t *testing.T) {
	h := testRouter()
	for path, code := range map[string]int{"/healthz": 200, "/nope": 404, "/.well-known/openid-configuration": 200, "/oauth2/keys": 200, "/oauth2/auth": 200} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != code {
			t.Errorf("%s: %d, ожидалось %d", path, w.Code, code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
		t.Errorf("healthz: %q", w.Body.String())
	}
	for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"} {
		if w.Header().Get(k) != v {
			t.Errorf("%s=%q", k, w.Header().Get(k))
		}
	}
	if !strings.Contains(w.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Error("нет HSTS")
	}
}

func TestRateLimitToken(t *testing.T) {
	h := testRouter()
	var last int
	for i := 0; i < 15; i++ {
		r := httptest.NewRequest("POST", "/oauth2/token", nil)
		r.RemoteAddr = "1.2.3.4:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		last = w.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("после 15 запросов ожидался 429, получено %d", last)
	}
	r := httptest.NewRequest("POST", "/oauth2/token", nil)
	r.RemoteAddr = "9.9.9.9:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("другой IP не должен ограничиваться: %d", w.Code)
	}
}

func TestBodyLimit(t *testing.T) {
	h := New(Options{OIDC: Handlers{Token: func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "big", http.StatusRequestEntityTooLarge)
			return
		}
	}}})
	r := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader("a="+strings.Repeat("x", 2<<20)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("лимит тела: %d", w.Code)
	}
}

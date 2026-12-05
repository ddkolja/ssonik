package login

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"dieza.net/sso/internal/config"
	"dieza.net/sso/internal/oidc"
)

type fakeMailer struct{ sent chan [2]string }

func (f *fakeMailer) Send(to string, msg []byte) error {
	f.sent <- [2]string{to, string(msg)}
	return nil
}

func newHandler(t *testing.T) (*Handler, http.Handler, *fakeMailer) {
	t.Helper()
	st := testStore(t)
	cfg := &config.Config{Issuer: "https://sso.dieza.net", PublicURL: "https://sso.dieza.net", MailFrom: "no-reply@dieza.net",
		TelegramBotToken: botToken, TelegramBotName: "dieza_bot", SessionTTL: time.Hour}
	fm := &fakeMailer{sent: make(chan [2]string, 4)}
	h := NewHandler(cfg, st, fm)
	r := chi.NewRouter()
	h.Routes(r)
	return h, r, fm
}

func TestLoginPageHasCSRFAndTelegram(t *testing.T) {
	_, r, _ := newHandler(t)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/login?return_to="+url.QueryEscape("/oauth2/auth?client_id=x"), nil))
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `data-telegram-login="dieza_bot"`) || !strings.Contains(body, `name="csrf"`) ||
		!strings.Contains(body, "https://sso.dieza.net/login/telegram") {
		t.Fatalf("страница: %d\n%s", w.Code, body)
	}
	if strings.Contains(body, "/login/google") {
		t.Fatal("Google не настроен — кнопки быть не должно")
	}
	if !strings.Contains(w.Header().Get("Set-Cookie"), "sso_csrf=") {
		t.Fatalf("нет csrf-cookie: %v", w.Header()["Set-Cookie"])
	}
}

func csrfPair(t *testing.T, r http.Handler) (cookie *http.Cookie, token string) {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/login", nil))
	for _, c := range w.Result().Cookies() {
		if c.Name == "sso_csrf" {
			cookie = c
		}
	}
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if cookie == nil || m == nil {
		t.Fatal("нет csrf")
	}
	return cookie, m[1]
}

func TestEmailFlow(t *testing.T) {
	_, r, fm := newHandler(t)
	ck, tok := csrfPair(t, r)
	post := func(path string, form url.Values, withCookie bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withCookie {
			req.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	// без CSRF — отказ, письмо не уходит
	if w := post("/login/email/send", url.Values{"email": {"a@example.com"}}, false); w.Code != 403 {
		t.Fatalf("без csrf: %d", w.Code)
	}
	select {
	case <-fm.sent:
		t.Fatal("письмо ушло без csrf")
	case <-time.After(100 * time.Millisecond):
	}
	// с CSRF — 200 и письмо
	w := post("/login/email/send", url.Values{"email": {" A@Example.com "}, "csrf": {tok}, "return_to": {"/oauth2/auth?client_id=x"}}, true)
	if w.Code != 200 {
		t.Fatalf("send: %d", w.Code)
	}
	var mail [2]string
	select {
	case mail = <-fm.sent:
	case <-time.After(2 * time.Second):
		t.Fatal("письмо не отправлено")
	}
	if mail[0] != "a@example.com" {
		t.Fatalf("адрес: %q", mail[0])
	}
	link := regexp.MustCompile(`https://sso\.dieza\.net/login/email/verify\?[^\s]+`).FindString(mail[1])
	if link == "" {
		t.Fatalf("нет ссылки: %s", mail[1])
	}
	u, _ := url.Parse(link)

	// GET только показывает подтверждение и токен не гасит (защита от сканеров почты)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", u.RequestURI(), nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `method="post"`) {
			t.Fatalf("GET verify: %d %s", w.Code, w.Body.String())
		}
	}
	form := url.Values{"token": {u.Query().Get("token")}, "return_to": {u.Query().Get("return_to")}, "csrf": {tok}}
	w = post("/login/email/verify", form, true)
	if w.Code != 302 || w.Header().Get("Location") != "/oauth2/auth?client_id=x" {
		t.Fatalf("verify: %d %q", w.Code, w.Header().Get("Location"))
	}
	var sess *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == oidc.SessionCookie {
			sess = c
		}
	}
	if sess == nil || !sess.HttpOnly || !sess.Secure || sess.Path != "/" || sess.MaxAge != 3600 || sess.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie: %+v", sess)
	}
	// повторное использование токена
	if w := post("/login/email/verify", form, true); w.Code == 302 {
		t.Fatal("токен принят повторно")
	}
}

func TestEmailSendDoesNotEnumerate(t *testing.T) {
	_, r, fm := newHandler(t)
	ck, tok := csrfPair(t, r)
	var bodies []string
	for _, e := range []string{"new@example.com", "not-an-email", ""} {
		req := httptest.NewRequest("POST", "/login/email/send", strings.NewReader(url.Values{"email": {e}, "csrf": {tok}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(ck)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%q: %d", e, w.Code)
		}
		bodies = append(bodies, w.Body.String())
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatal("ответ зависит от адреса")
	}
	<-fm.sent // ушло только одно письмо — валидному адресу
	select {
	case m := <-fm.sent:
		t.Fatalf("лишнее письмо: %v", m[0])
	case <-time.After(150 * time.Millisecond):
	}
}

func TestTelegramLogin(t *testing.T) {
	_, r, _ := newHandler(t)
	p := sign(map[string]string{"id": "42", "first_name": "Иван", "auth_date": strconv.FormatInt(time.Now().Unix(), 10)})
	req := httptest.NewRequest("GET", "/login/telegram?"+p.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "sso_return_to", Value: url.QueryEscape("/oauth2/auth?client_id=x")})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 302 || w.Header().Get("Location") != "/oauth2/auth?client_id=x" {
		t.Fatalf("telegram: %d %q", w.Code, w.Header().Get("Location"))
	}
	// подделка
	p.Set("id", "43")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/login/telegram?"+p.Encode(), nil))
	if w.Code == 302 {
		t.Fatal("подделанный Telegram принят")
	}
}

func TestReturnToAllowlist(t *testing.T) {
	for in, want := range map[string]string{
		"/oauth2/auth?client_id=x":     "/oauth2/auth?client_id=x",
		"https://evil.com/oauth2/auth": "/", "//evil.com/oauth2/auth": "/", "/other": "/", "": "/",
	} {
		if got := oidc.SafeReturnTo(in); got != want {
			t.Errorf("SafeReturnTo(%q)=%q, ожидалось %q", in, got, want)
		}
	}
	_ = context.Background()
}

func chiRouter(h *Handler) http.Handler            { r := chi.NewRouter(); h.Routes(r); return r }
func httptestRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }
func newReq(method, target string) *http.Request   { return httptest.NewRequest(method, target, nil) }

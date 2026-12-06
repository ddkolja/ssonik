package login

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	netmail "net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dieza.net/sso/internal/config"
	"dieza.net/sso/internal/httpapi"
	"dieza.net/sso/internal/mail"
	"dieza.net/sso/internal/oidc"
	"dieza.net/sso/internal/store"
)

const (
	csrfCookie     = "sso_csrf"
	returnToCookie = "sso_return_to"
)

// Mailer отправляет письмо; реализуется mail.SMTP.
type Mailer interface {
	Send(to string, msg []byte) error
}

type Handler struct {
	cfg    *config.Config
	st     *store.Store
	mailer Mailer
	secure bool
	google bool
	apple  bool
}

func NewHandler(cfg *config.Config, st *store.Store, m Mailer) *Handler {
	h := &Handler{cfg: cfg, st: st, mailer: m, secure: strings.HasPrefix(cfg.PublicURL, "https://")}
	h.setupGoth()
	return h
}

func (h *Handler) Routes(r chi.Router) {
	h.mountGoth(r)
	r.Get("/login", h.page)
	r.Get("/login/telegram", h.telegram)
	r.With(httpapi.RateLimit(10)).Post("/login/email/send", h.emailSend)
	r.Get("/login/email/verify", h.emailConfirmPage)
	r.With(httpapi.RateLimit(30)).Post("/login/email/verify", h.emailVerify)
	r.Get("/login/email/required", h.emailRequiredPage)
	r.With(httpapi.RateLimit(10)).Post("/login/email/required", h.emailRequiredSend)
	r.Get("/login/logout", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/logout", http.StatusFound) })
}

func randString() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (h *Handler) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	site := http.SameSiteLaxMode
	if name == returnToCookie && h.secure {
		site = http.SameSiteNoneMode // callback Apple — кросс-сайтовый POST
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: h.secure, SameSite: site})
}

// startSession создаёт сессию SSO и ставит cookie.
func (h *Handler) startSession(w http.ResponseWriter, r *http.Request, userID string) error {
	tok, _, err := h.st.CreateSession(r.Context(), userID, h.cfg.SessionTTL)
	if err != nil {
		return err
	}
	h.setCookie(w, oidc.SessionCookie, tok, int(h.cfg.SessionTTL/time.Second))
	h.setCookie(w, returnToCookie, "", -1)
	return nil
}

func requiredURL(rt string) string {
	return "/login/email/required?return_to=" + url.QueryEscape(oidc.SafeReturnTo(rt))
}

// finishLogin создаёт сессию и уводит дальше. Новому аккаунту без подтверждённой почты —
// сначала привязка почты: без неё следующие входы через другой провайдер создадут дубли.
func (h *Handler) finishLogin(w http.ResponseWriter, r *http.Request, u *store.User) error {
	rt := h.returnTo(r)
	if err := h.startSession(w, r, u.ID); err != nil {
		return err
	}
	if u.EmailRequired {
		http.Redirect(w, r, requiredURL(rt), http.StatusFound)
		return nil
	}
	http.Redirect(w, r, rt, http.StatusFound)
	return nil
}

// sessionUser — пользователь по cookie сессии SSO.
func (h *Handler) sessionUser(r *http.Request) *store.User {
	c, err := r.Cookie(oidc.SessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	uid, _, err := h.st.Session(r.Context(), c.Value)
	if err != nil {
		return nil
	}
	u, err := h.st.User(r.Context(), uid)
	if err != nil {
		return nil
	}
	return u
}

func (h *Handler) returnTo(r *http.Request) string {
	if v := r.FormValue("return_to"); v != "" {
		return oidc.SafeReturnTo(v)
	}
	if c, err := r.Cookie(returnToCookie); err == nil {
		if v, err := url.QueryUnescape(c.Value); err == nil {
			return oidc.SafeReturnTo(v)
		}
	}
	return "/"
}

// checkCSRF — double-submit: поле формы должно совпасть с cookie.
func checkCSRF(r *http.Request) bool {
	c, err := r.Cookie(csrfCookie)
	if err != nil || c.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.FormValue("csrf"))) == 1
}

func (h *Handler) page(w http.ResponseWriter, r *http.Request) {
	csrf := randString()
	h.setCookie(w, csrfCookie, csrf, 3600)
	rt := oidc.SafeReturnTo(r.URL.Query().Get("return_to"))
	if rt != "/" {
		h.setCookie(w, returnToCookie, url.QueryEscape(rt), 600)
	}
	renderLogin(w, loginData{
		CSRF: csrf, ReturnTo: rt, TelegramBot: h.cfg.TelegramBotName, PublicURL: h.cfg.PublicURL,
		Google: h.google, Apple: h.apple,
	})
}

func (h *Handler) telegram(w http.ResponseWriter, r *http.Request) {
	tu, err := VerifyTelegram(r.URL.Query(), h.cfg.TelegramBotToken, time.Now())
	if err != nil {
		slog.Warn("telegram login rejected", "err", err)
		http.Error(w, "Не удалось подтвердить вход через Telegram", http.StatusUnauthorized)
		return
	}
	u, err := Resolve(r.Context(), h.st, Identity{Provider: "telegram", Subject: itoa(tu.ID), Name: tu.Name})
	if err != nil {
		slog.Error("telegram resolve", "err", err)
		http.Error(w, "Ошибка входа", http.StatusInternalServerError)
		return
	}
	if err := h.finishLogin(w, r, u); err != nil {
		http.Error(w, "Ошибка входа", http.StatusInternalServerError)
		return
	}
}

func (h *Handler) emailSend(w http.ResponseWriter, r *http.Request) {
	if !checkCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// ответ не зависит от адреса и от наличия аккаунта
	defer renderSent(w)
	addr, err := netmail.ParseAddress(strings.TrimSpace(r.FormValue("email")))
	if err != nil || strings.ContainsAny(addr.Address, "\r\n") {
		return
	}
	email := strings.ToLower(addr.Address)
	rt := h.returnTo(r)
	raw, err := h.st.CreateLoginToken(r.Context(), email)
	if err != nil {
		slog.Error("login token", "err", err)
		return
	}
	q := url.Values{"token": {raw}}
	if rt != "/" {
		q.Set("return_to", rt)
	}
	link := h.cfg.PublicURL + "/login/email/verify?" + q.Encode()
	go func() { // в фоне: время ответа не выдаёт состояние
		if err := h.mailer.Send(email, mail.LoginMessage(h.cfg.MailFrom, email, link)); err != nil {
			slog.Error("send login mail", "err", err)
		}
	}()
}

// emailConfirmPage не гасит токен: ссылку могут открыть почтовые сканеры.
func (h *Handler) emailConfirmPage(w http.ResponseWriter, r *http.Request) {
	csrf := randString()
	h.setCookie(w, csrfCookie, csrf, 3600)
	renderConfirm(w, confirmData{Token: r.URL.Query().Get("token"), ReturnTo: oidc.SafeReturnTo(r.URL.Query().Get("return_to")), CSRF: csrf})
}

func (h *Handler) emailVerify(w http.ResponseWriter, r *http.Request) {
	if !checkCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	email, uid, err := h.st.ConsumeLoginToken(r.Context(), r.FormValue("token"))
	if err != nil {
		http.Error(w, "Ссылка недействительна или устарела. Запросите новую.", http.StatusBadRequest)
		return
	}
	if uid != "" {
		// ссылка привязки почты к уже вошедшему пользователю (регистрация без почты)
		if err := h.st.AttachEmail(r.Context(), uid, email); err != nil {
			if errors.Is(err, store.ErrEmailTaken) {
				http.Error(w, "Эта почта уже привязана к другому аккаунту. Войдите через неё.", http.StatusConflict)
				return
			}
			slog.Error("attach email", "err", err)
			http.Error(w, "Ошибка входа", http.StatusInternalServerError)
			return
		}
		if err := h.startSession(w, r, uid); err != nil {
			http.Error(w, "Ошибка входа", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, h.returnTo(r), http.StatusFound)
		return
	}
	u, err := Resolve(r.Context(), h.st, Identity{Provider: "email", Subject: email, Email: email, EmailVerified: true})
	if err != nil {
		slog.Error("email resolve", "err", err)
		http.Error(w, "Ошибка входа", http.StatusInternalServerError)
		return
	}
	if err := h.startSession(w, r, u.ID); err != nil {
		http.Error(w, "Ошибка входа", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, h.returnTo(r), http.StatusFound)
}

// emailRequiredPage — привязка почты новому пользователю, созданному без подтверждённой почты.
// Старые пользователи (email_required=false) сюда не попадают.
func (h *Handler) emailRequiredPage(w http.ResponseWriter, r *http.Request) {
	u := h.sessionUser(r)
	if u == nil {
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	rt := oidc.SafeReturnTo(r.URL.Query().Get("return_to"))
	if !u.EmailRequired {
		http.Redirect(w, r, rt, http.StatusFound)
		return
	}
	csrf := randString()
	h.setCookie(w, csrfCookie, csrf, 3600)
	renderRequired(w, requiredData{CSRF: csrf, ReturnTo: rt, Email: u.Email})
}

// emailRequiredSend отправляет ссылку подтверждения на введённый адрес.
func (h *Handler) emailRequiredSend(w http.ResponseWriter, r *http.Request) {
	if !checkCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	u := h.sessionUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	rt := h.returnTo(r)
	rawEmail := strings.TrimSpace(r.FormValue("email"))
	fail := func(msg string) {
		renderRequired(w, requiredData{CSRF: r.FormValue("csrf"), ReturnTo: rt, Email: rawEmail, Error: msg})
	}
	addr, err := netmail.ParseAddress(rawEmail)
	if err != nil || strings.ContainsAny(addr.Address, "\r\n") {
		fail("Введите корректный адрес почты.")
		return
	}
	email := strings.ToLower(addr.Address)
	taken, err := h.st.EmailTaken(r.Context(), email, u.ID)
	if err != nil {
		slog.Error("email taken", "err", err)
		http.Error(w, "Ошибка", http.StatusInternalServerError)
		return
	}
	if taken {
		fail("Эта почта уже привязана к другому аккаунту. Войдите через неё или укажите другую.")
		return
	}
	token, err := h.st.CreateLoginTokenForUser(r.Context(), email, u.ID)
	if err != nil {
		slog.Error("login token for user", "err", err)
		http.Error(w, "Ошибка", http.StatusInternalServerError)
		return
	}
	q := url.Values{"token": {token}}
	if rt != "/" {
		q.Set("return_to", rt)
	}
	link := h.cfg.PublicURL + "/login/email/verify?" + q.Encode()
	go func() {
		if err := h.mailer.Send(email, mail.LoginMessage(h.cfg.MailFrom, email, link)); err != nil {
			slog.Error("send login mail", "err", err)
		}
	}()
	renderSent(w)
}

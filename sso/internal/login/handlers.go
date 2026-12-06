package login

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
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
	if err := h.startSession(w, r, u.ID); err != nil {
		http.Error(w, "Ошибка входа", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, h.returnTo(r), http.StatusFound)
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
	email, err := h.st.ConsumeLoginToken(r.Context(), r.FormValue("token"))
	if err != nil {
		http.Error(w, "Ссылка недействительна или устарела. Запросите новую.", http.StatusBadRequest)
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

package login

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	"github.com/markbates/goth/gothic"
	"github.com/markbates/goth/providers/apple"
	"github.com/markbates/goth/providers/google"

	"dieza.net/sso/internal/config"
)

// appleSecretLifetime: Apple допускает client secret до 6 месяцев; goth хранит секрет неизменным,
// поэтому выпускаем на 150 дней (сервис перезапускается при каждой выкладке).
const appleSecretLifetime = 150 * 24 * time.Hour

// AppleClientSecret собирает client secret — ES256 JWT, подписанный ключом .p8.
func AppleClientSecret(cfg *config.Config, now time.Time) (string, error) {
	key := strings.ReplaceAll(cfg.ApplePrivateKeyPEM, `\n`, "\n")
	if strings.TrimSpace(key) == "" {
		return "", errors.New("apple: SSO_APPLE_PRIVATE_KEY не задан")
	}
	s, err := apple.MakeSecret(apple.SecretParams{
		PKCS8PrivateKey: key, TeamId: cfg.AppleTeamID, KeyId: cfg.AppleKeyID, ClientId: cfg.AppleClientID,
		Iat: int(now.Unix()), Exp: int(now.Add(appleSecretLifetime).Unix()),
	})
	if err != nil {
		return "", err
	}
	return *s, nil
}

// setupGoth регистрирует настроенных провайдеров и хранилище состояния (подписанная cookie, 10 минут).
func (h *Handler) setupGoth() {
	store := sessions.NewCookieStore([]byte(h.cfg.GlobalSecret))
	store.MaxAge(600)
	store.Options.Path = "/"
	store.Options.HttpOnly = true
	store.Options.Secure = h.secure
	// callback Apple — кросс-сайтовый POST (form_post): Lax-cookie на нём не передаётся
	store.Options.SameSite = http.SameSiteLaxMode
	if h.secure {
		store.Options.SameSite = http.SameSiteNoneMode
	}
	gothic.Store = store

	var ps []goth.Provider
	if h.cfg.GoogleClientID != "" {
		ps = append(ps, google.New(h.cfg.GoogleClientID, h.cfg.GoogleClientSecret, h.cfg.PublicURL+"/login/google/callback", "email", "profile"))
	}
	if h.cfg.AppleClientID != "" {
		secret, err := AppleClientSecret(h.cfg, time.Now())
		if err != nil {
			slog.Error("apple login отключён", "err", err)
		} else {
			ps = append(ps, apple.New(h.cfg.AppleClientID, secret, h.cfg.PublicURL+"/login/apple/callback", nil, apple.ScopeName, apple.ScopeEmail))
			h.apple = true
		}
	}
	h.google = h.cfg.GoogleClientID != ""
	goth.UseProviders(ps...)
}

func (h *Handler) mountGoth(r chi.Router) {
	if h.google {
		r.Get("/login/google", h.gothBegin("google"))
		r.Get("/login/google/callback", h.gothCallback("google"))
	}
	if h.apple {
		r.Get("/login/apple", h.gothBegin("apple"))
		r.Post("/login/apple/callback", h.gothCallback("apple"))
	}
}

func withProvider(r *http.Request, name string) *http.Request {
	q := r.URL.Query()
	q.Set("provider", name)
	r2 := r.Clone(r.Context())
	r2.URL.RawQuery = q.Encode()
	return r2
}

func (h *Handler) gothBegin(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		gothic.BeginAuthHandler(w, withProvider(r, name))
	}
}

func (h *Handler) gothCallback(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		gu, err := gothic.CompleteUserAuth(w, withProvider(r, name))
		if err != nil {
			slog.Warn("oauth login rejected", "provider", name, "err", err)
			http.Error(w, "Не удалось выполнить вход", http.StatusUnauthorized)
			return
		}
		u, err := Resolve(r.Context(), h.st, identityFromGoth(gu))
		if err != nil {
			slog.Error("oauth resolve", "provider", name, "err", err)
			http.Error(w, "Ошибка входа", http.StatusInternalServerError)
			return
		}
		if err := h.startSession(w, r, u.ID); err != nil {
			http.Error(w, "Ошибка входа", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, h.returnTo(r), http.StatusFound)
	}
}

// identityFromGoth переводит пользователя goth в Identity. Подтверждённой считаем только почту, про которую
// провайдер это явно сказал: Google — verified_email=true; Apple — любая, кроме relay-адреса.
func identityFromGoth(u goth.User) Identity {
	id := Identity{Provider: u.Provider, Subject: u.UserID, Email: u.Email, Name: strings.TrimSpace(u.Name)}
	switch u.Provider {
	case "google":
		v, _ := u.RawData["verified_email"].(bool)
		id.EmailVerified = v && u.Email != ""
	case "apple":
		id.EmailVerified = u.Email != "" && !strings.HasSuffix(strings.ToLower(u.Email), "@privaterelay.appleid.com")
	}
	return id
}

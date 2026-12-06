// Package httpapi собирает HTTP-роутер SSO.
package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// Handlers — обработчики OIDC (методы oidc.Server).
type Handlers struct {
	Discovery, JWKS, Authorize, Token, UserInfo, Revoke, Introspect, Logout http.HandlerFunc
}

type Options struct {
	Secure bool
	OIDC   Handlers
	// Mount добавляет остальные маршруты (login и т.п.); к /login/email/send лимит применяет сам Mount.
	Mount func(r chi.Router)
	// RateLimitPerMinute — запросов в минуту на IP для /oauth2/token (по умолчанию 10).
	RateLimitPerMinute int
}

func New(o Options) http.Handler {
	if o.RateLimitPerMinute == 0 {
		o.RateLimitPerMinute = 10
	}
	r := chi.NewRouter()
	r.Use(middleware.RequestID, middleware.RealIP, middleware.Recoverer)
	r.Use(requestLog)
	r.Use(securityHeaders(o.Secure), bodyLimit(1<<20))

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})
	h := o.OIDC
	route := func(method, path string, f http.HandlerFunc) {
		if f != nil {
			r.Method(method, path, f)
		}
	}
	route("GET", "/.well-known/openid-configuration", h.Discovery)
	route("GET", "/oauth2/keys", h.JWKS)
	route("GET", "/oauth2/auth", h.Authorize)
	if h.Token != nil {
		r.With(newLimiter(o.RateLimitPerMinute).middleware).Post("/oauth2/token", h.Token)
	}
	route("GET", "/userinfo", h.UserInfo)
	route("POST", "/userinfo", h.UserInfo)
	route("POST", "/oauth2/revoke", h.Revoke)
	route("POST", "/oauth2/introspect", h.Introspect)
	route("GET", "/logout", h.Logout)
	if o.Mount != nil {
		o.Mount(r)
	}
	return r
}

func requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		// query не логируем: в ней code/state/token
		slog.Info("http", "id", middleware.GetReqID(r.Context()), "method", r.Method, "path", r.URL.Path,
			"status", ww.Status(), "ms", time.Since(start).Milliseconds())
	})
}

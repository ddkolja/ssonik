package oidc

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/token/jwt"

	"dieza.net/sso/internal/config"
	"dieza.net/sso/internal/store"
)

// SessionCookie — cookie сессии SSO.
const SessionCookie = "sso_sid"

// Server объединяет fosite и данные SSO; обработчики OIDC — его методы.
type Server struct {
	oauth fosite.OAuth2Provider
	cfg   *config.Config
	st    *store.Store
	keys  *Keys
}

func NewServer(cfg *config.Config, st *store.Store, keys *Keys) *Server {
	return &Server{oauth: NewProvider(cfg, st, keys), cfg: cfg, st: st, keys: keys}
}

// Authorize — GET /oauth2/auth. Без сессии SSO уводит на /login, затем возвращает сюда.
func (s *Server) Authorize(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ar, err := s.oauth.NewAuthorizeRequest(ctx, r)
	if err != nil {
		s.oauth.WriteAuthorizeError(ctx, w, ar, err)
		return
	}
	user := s.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	// Новый аккаунт без подтверждённой почты: токены не выдаём, пока почта не привязана.
	if user.EmailRequired {
		http.Redirect(w, r, "/login/email/required?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	// first-party клиенты: согласие автоматическое
	for _, sc := range ar.GetRequestedScopes() {
		ar.GrantScope(sc)
	}
	for _, a := range ar.GetClient().GetAudience() {
		ar.GrantAudience(a)
	}
	ar.SetSession(s.newSession(user, ar.GetGrantedScopes()))
	resp, err := s.oauth.NewAuthorizeResponse(ctx, ar, ar.GetSession())
	if err != nil {
		s.oauth.WriteAuthorizeError(ctx, w, ar, err)
		return
	}
	s.oauth.WriteAuthorizeResponse(ctx, w, ar, resp)
}

func (s *Server) currentUser(r *http.Request) *store.User {
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	uid, _, err := s.st.Session(r.Context(), c.Value)
	if err != nil {
		return nil
	}
	u, err := s.st.User(r.Context(), uid)
	if err != nil {
		return nil
	}
	return u
}

func (s *Server) newSession(u *store.User, scopes fosite.Arguments) *Session {
	now := time.Now().UTC()
	subj := u.Subject
	sess := NewSession()
	sess.DefaultSession.Subject = subj
	extra := map[string]interface{}{"roles": []string{}}
	if scopes.Has("email") {
		extra["email"] = u.Email
		extra["email_verified"] = u.EmailVerified
	}
	if scopes.Has("profile") {
		extra["name"] = u.Name
	}
	sess.DefaultSession.Claims = &jwt.IDTokenClaims{
		Subject: subj, Issuer: s.cfg.Issuer, AuthTime: now, RequestedAt: now, IssuedAt: now, Extra: extra,
	}
	sess.JWTClaims = &jwt.JWTClaims{Subject: subj, Issuer: s.cfg.Issuer, Extra: copyMap(extra)}
	return sess
}

func copyMap(m map[string]interface{}) map[string]interface{} {
	c := make(map[string]interface{}, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// SafeReturnTo допускает только путь /oauth2/auth на нашем хосте (относительный).
func SafeReturnTo(v string) string {
	u, err := url.Parse(v)
	if err != nil || u.Host != "" || u.Scheme != "" || !strings.HasPrefix(u.Path, "/oauth2/auth") || strings.HasPrefix(v, "//") {
		return "/"
	}
	return u.RequestURI()
}

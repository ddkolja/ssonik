package oidc

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/ory/fosite"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Discovery — GET /.well-known/openid-configuration.
func (s *Server) Discovery(w http.ResponseWriter, _ *http.Request) {
	iss := s.cfg.Issuer
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/oauth2/auth",
		"token_endpoint":                        iss + "/oauth2/token",
		"userinfo_endpoint":                     iss + "/userinfo",
		"jwks_uri":                              iss + "/oauth2/keys",
		"end_session_endpoint":                  iss + "/logout",
		"revocation_endpoint":                   iss + "/oauth2/revoke",
		"introspection_endpoint":                iss + "/oauth2/introspect",
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access"},
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "name", "roles"},
	})
}

// JWKS — GET /oauth2/keys.
func (s *Server) JWKS(w http.ResponseWriter, _ *http.Request) {
	b, err := s.keys.JWKS()
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(b)
}

// UserInfo — GET/POST /userinfo по Bearer access-токену.
func (s *Server) UserInfo(w http.ResponseWriter, r *http.Request) {
	unauthorized := func() {
		w.Header().Set("WWW-Authenticate", `Bearer realm="sso"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
	}
	h := r.Header.Get("Authorization")
	if len(h) < 8 || !strings.EqualFold(h[:7], "bearer ") {
		unauthorized()
		return
	}
	sess := NewSession()
	_, ar, err := s.oauth.IntrospectToken(r.Context(), strings.TrimSpace(h[7:]), fosite.AccessToken, sess)
	if err != nil {
		unauthorized()
		return
	}
	if !ar.GetGrantedScopes().Has("openid") {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient_scope"})
		return
	}
	out := map[string]any{"sub": ar.GetSession().GetSubject()}
	if cs, ok := ar.GetSession().(*Session); ok && cs.DefaultSession != nil && cs.DefaultSession.Claims != nil {
		for k, v := range cs.DefaultSession.Claims.Extra {
			out[k] = v
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// Revoke — POST /oauth2/revoke.
func (s *Server) Revoke(w http.ResponseWriter, r *http.Request) {
	err := s.oauth.NewRevocationRequest(r.Context(), r)
	s.oauth.WriteRevocationResponse(r.Context(), w, err)
}

// Introspect — POST /oauth2/introspect, только для confidential-клиентов.
func (s *Server) Introspect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, _, ok := r.BasicAuth()
	if !ok {
		_ = r.ParseForm()
		id = r.PostForm.Get("client_id")
	}
	if cl, err := s.st.GetClient(ctx, id); err != nil || cl.IsPublic() {
		w.Header().Set("WWW-Authenticate", `Basic realm="sso"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	resp, err := s.oauth.NewIntrospectionRequest(ctx, r, NewSession())
	if err != nil {
		s.oauth.WriteIntrospectionError(ctx, w, err)
		return
	}
	s.oauth.WriteIntrospectionResponse(ctx, w, resp)
}

// Logout — RP-initiated logout: гасит сессию SSO и возвращает на разрешённый адрес.
func (s *Server) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
		_ = s.st.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: strings.HasPrefix(s.cfg.Issuer, "https://"), SameSite: http.SameSiteLaxMode})
	target := r.URL.Query().Get("post_logout_redirect_uri")
	if target == "" || !allowedLogoutRedirect(target) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Вы вышли из DIEZA.NET"))
		return
	}
	u, _ := url.Parse(target)
	if st := r.URL.Query().Get("state"); st != "" {
		q := u.Query()
		q.Set("state", st)
		u.RawQuery = q.Encode()
	}
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// allowedLogoutRedirect: https на dieza.net и его поддомены, либо схема приложения scoreomr://.
func allowedLogoutRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "scoreomr":
		return true
	case "https":
		h := strings.ToLower(u.Hostname())
		return h == "dieza.net" || strings.HasSuffix(h, ".dieza.net")
	}
	return false
}

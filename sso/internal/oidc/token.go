package oidc

import (
	"net/http"
)

// Token — POST /oauth2/token.
func (s *Server) Token(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ar, err := s.oauth.NewAccessRequest(ctx, r, NewSession())
	if err != nil {
		s.oauth.WriteAccessError(ctx, w, ar, err)
		return
	}
	resp, err := s.oauth.NewAccessResponse(ctx, ar)
	if err != nil {
		s.oauth.WriteAccessError(ctx, w, ar, err)
		return
	}
	s.oauth.WriteAccessResponse(ctx, w, ar, resp)
}

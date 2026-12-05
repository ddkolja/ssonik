package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ory/fosite"
)

const tokenCols = `request_id, client_id, subject, requested_scope, granted_scope, audience, form, session, expires_at, invalidated`

type tokenRow struct {
	requestID, clientID, subject           string
	requestedScope, grantedScope, audience []string
	form, session                          []byte
	expiresAt                              time.Time
	invalidated                            bool
}

// insertToken пишет запрос fosite; keyCol — signature либо authorize_code (sso_oidc_request).
func (s *Store) insertToken(ctx context.Context, table, keyCol, key string, req fosite.Requester, ttl time.Duration) error {
	form, err := json.Marshal(req.GetRequestForm())
	if err != nil {
		return err
	}
	sess, err := json.Marshal(req.GetSession())
	if err != nil {
		return err
	}
	scopes := func(a fosite.Arguments) []string {
		if a == nil {
			return []string{}
		}
		return []string(a)
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO `+table+` (`+keyCol+`, `+tokenCols[:len(tokenCols)-len(", invalidated")]+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		key, req.GetID(), req.GetClient().GetID(), req.GetSession().GetSubject(),
		scopes(req.GetRequestedScopes()), scopes(req.GetGrantedScopes()), scopes(req.GetGrantedAudience()),
		form, sess, time.Now().Add(ttl))
	return err
}

func (s *Store) getToken(ctx context.Context, table, keyCol, key string, session fosite.Session) (fosite.Requester, bool, error) {
	var r tokenRow
	err := s.pool.QueryRow(ctx, `SELECT `+tokenCols+` FROM `+table+` WHERE `+keyCol+`=$1`, key).
		Scan(&r.requestID, &r.clientID, &r.subject, &r.requestedScope, &r.grantedScope, &r.audience,
			&r.form, &r.session, &r.expiresAt, &r.invalidated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, fosite.ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	if time.Now().After(r.expiresAt) {
		return nil, false, fosite.ErrNotFound
	}
	// fosite при revoke передаёт nil-сессию: нужны только ID и клиент
	if session != nil {
		if err := json.Unmarshal(r.session, session); err != nil {
			return nil, r.invalidated, fmt.Errorf("decode session: %w", err)
		}
	}
	cl, err := s.GetClient(ctx, r.clientID)
	if err != nil {
		return nil, r.invalidated, err
	}
	req := fosite.NewRequest()
	req.ID, req.Client, req.Session = r.requestID, cl, session
	req.RequestedScope = fosite.Arguments(r.requestedScope)
	req.GrantedScope = fosite.Arguments(r.grantedScope)
	req.GrantedAudience = fosite.Arguments(r.audience)
	if len(r.form) > 0 {
		if err := json.Unmarshal(r.form, &req.Form); err != nil {
			return nil, r.invalidated, fmt.Errorf("decode form: %w", err)
		}
	}
	return req, r.invalidated, nil
}

func (s *Store) exec(ctx context.Context, q string, args ...any) error {
	_, err := s.pool.Exec(ctx, q, args...)
	return err
}

// --- authorization code ---

func (s *Store) CreateAuthorizeCodeSession(ctx context.Context, sig string, req fosite.Requester) error {
	return s.insertToken(ctx, "sso_auth_code", "signature", sig, req, s.codeTTL)
}

func (s *Store) GetAuthorizeCodeSession(ctx context.Context, sig string, sess fosite.Session) (fosite.Requester, error) {
	req, inv, err := s.getToken(ctx, "sso_auth_code", "signature", sig, sess)
	if err != nil {
		return req, err
	}
	if inv {
		return req, fosite.ErrInvalidatedAuthorizeCode
	}
	return req, nil
}

func (s *Store) InvalidateAuthorizeCodeSession(ctx context.Context, sig string) error {
	return s.exec(ctx, `UPDATE sso_auth_code SET invalidated=true WHERE signature=$1`, sig)
}

// --- access token ---

func (s *Store) CreateAccessTokenSession(ctx context.Context, sig string, req fosite.Requester) error {
	return s.insertToken(ctx, "sso_access_token", "signature", sig, req, s.accessTTL)
}

func (s *Store) GetAccessTokenSession(ctx context.Context, sig string, sess fosite.Session) (fosite.Requester, error) {
	req, inv, err := s.getToken(ctx, "sso_access_token", "signature", sig, sess)
	if err != nil {
		return req, err
	}
	if inv {
		return nil, fosite.ErrNotFound
	}
	return req, nil
}

func (s *Store) DeleteAccessTokenSession(ctx context.Context, sig string) error {
	return s.exec(ctx, `DELETE FROM sso_access_token WHERE signature=$1`, sig)
}

// --- refresh token ---

func (s *Store) CreateRefreshTokenSession(ctx context.Context, sig, _ string, req fosite.Requester) error {
	return s.insertToken(ctx, "sso_refresh_token", "signature", sig, req, s.refreshTTL)
}

func (s *Store) GetRefreshTokenSession(ctx context.Context, sig string, sess fosite.Session) (fosite.Requester, error) {
	req, inv, err := s.getToken(ctx, "sso_refresh_token", "signature", sig, sess)
	if err != nil {
		return req, err
	}
	if inv {
		// requester нужен fosite для отзыва всей цепочки при повторном использовании
		return req, fosite.ErrInactiveToken
	}
	return req, nil
}

func (s *Store) DeleteRefreshTokenSession(ctx context.Context, sig string) error {
	return s.exec(ctx, `DELETE FROM sso_refresh_token WHERE signature=$1`, sig)
}

// RotateRefreshToken вызывается fosite до выдачи новой пары: sig — подпись СТАРОГО refresh-токена.
// Гасим его и access-токены этого запроса; повторное предъявление старого даст ErrInactiveToken.
func (s *Store) RotateRefreshToken(ctx context.Context, requestID, sig string) error {
	if err := s.exec(ctx, `UPDATE sso_refresh_token SET invalidated=true WHERE signature=$1`, sig); err != nil {
		return err
	}
	return s.exec(ctx, `UPDATE sso_access_token SET invalidated=true WHERE request_id=$1`, requestID)
}

func (s *Store) RevokeAccessToken(ctx context.Context, requestID string) error {
	return s.exec(ctx, `UPDATE sso_access_token SET invalidated=true WHERE request_id=$1`, requestID)
}

func (s *Store) RevokeRefreshToken(ctx context.Context, requestID string) error {
	return s.exec(ctx, `UPDATE sso_refresh_token SET invalidated=true WHERE request_id=$1`, requestID)
}

// --- PKCE ---

func (s *Store) CreatePKCERequestSession(ctx context.Context, sig string, req fosite.Requester) error {
	return s.insertToken(ctx, "sso_pkce", "signature", sig, req, s.codeTTL)
}

func (s *Store) GetPKCERequestSession(ctx context.Context, sig string, sess fosite.Session) (fosite.Requester, error) {
	req, _, err := s.getToken(ctx, "sso_pkce", "signature", sig, sess)
	return req, err
}

func (s *Store) DeletePKCERequestSession(ctx context.Context, sig string) error {
	return s.exec(ctx, `DELETE FROM sso_pkce WHERE signature=$1`, sig)
}

// --- OpenID Connect ---

func (s *Store) CreateOpenIDConnectSession(ctx context.Context, authorizeCode string, req fosite.Requester) error {
	return s.insertToken(ctx, "sso_oidc_request", "authorize_code", authorizeCode, req, s.oidcTTL)
}

func (s *Store) GetOpenIDConnectSession(ctx context.Context, authorizeCode string, req fosite.Requester) (fosite.Requester, error) {
	r, _, err := s.getToken(ctx, "sso_oidc_request", "authorize_code", authorizeCode, req.GetSession())
	return r, err
}

func (s *Store) DeleteOpenIDConnectSession(ctx context.Context, authorizeCode string) error {
	return s.exec(ctx, `DELETE FROM sso_oidc_request WHERE authorize_code=$1`, authorizeCode)
}

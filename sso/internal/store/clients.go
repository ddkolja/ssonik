package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

type ClientSpec struct {
	ID, Name       string
	Public         bool
	Redirects      []string
	Scopes, Grants string
	Audience       string
}

type ClientInfo struct {
	ID, Name, Scopes string
	Public           bool
	Redirects        []string
}

// CreateClient заводит клиента. Для confidential возвращает секрет (показывается один раз, в БД — sha256).
func (s *Store) CreateClient(ctx context.Context, c ClientSpec) (string, error) {
	if c.ID == "" || len(c.Redirects) == 0 {
		return "", errors.New("нужны id и хотя бы один redirect_uri")
	}
	if c.Scopes == "" {
		c.Scopes = "openid profile email offline_access"
	}
	if c.Grants == "" {
		c.Grants = "authorization_code refresh_token"
	}
	secret, hash := "", []byte{}
	if !c.Public {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		secret = hex.EncodeToString(b)
		h := sha256.Sum256([]byte(secret))
		hash = h[:]
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO sso_client (client_id, name, hashed_secret, public, grant_types, scopes, audience)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, c.ID, c.Name, hash, c.Public, c.Grants, c.Scopes, c.Audience); err != nil {
		return "", err
	}
	for _, u := range c.Redirects {
		if _, err := tx.Exec(ctx, `INSERT INTO sso_client_redirect (client_id, uri) VALUES ($1,$2)`, c.ID, u); err != nil {
			return "", err
		}
	}
	return secret, tx.Commit(ctx)
}

func (s *Store) ListClients(ctx context.Context) ([]ClientInfo, error) {
	rows, err := s.pool.Query(ctx, `SELECT c.client_id, c.name, c.scopes, c.public,
		coalesce(array_agg(r.uri ORDER BY r.uri) FILTER (WHERE r.uri IS NOT NULL), '{}')
		FROM sso_client c LEFT JOIN sso_client_redirect r ON r.client_id=c.client_id
		GROUP BY c.client_id, c.name, c.scopes, c.public ORDER BY c.client_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientInfo
	for rows.Next() {
		var ci ClientInfo
		if err := rows.Scan(&ci.ID, &ci.Name, &ci.Scopes, &ci.Public, &ci.Redirects); err != nil {
			return nil, err
		}
		out = append(out, ci)
	}
	return out, rows.Err()
}

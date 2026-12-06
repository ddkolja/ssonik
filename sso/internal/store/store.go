// Package store реализует хранилища fosite и данные SSO поверх PostgreSQL.
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ory/fosite"
)

type Store struct {
	pool                                    *pgxpool.Pool
	codeTTL, accessTTL, refreshTTL, oidcTTL time.Duration
}

func New(pool *pgxpool.Pool, codeTTL, accessTTL, refreshTTL time.Duration) *Store {
	return &Store{pool: pool, codeTTL: codeTTL, accessTTL: accessTTL, refreshTTL: refreshTTL, oidcTTL: 10 * time.Minute}
}

type client struct {
	ID, Name  string
	Secret    []byte
	Public    bool
	Redirect  []string
	Grants    []string
	Responses []string
	Scopes    []string
	Audience  []string
}

func (c *client) GetID() string                      { return c.ID }
func (c *client) GetHashedSecret() []byte            { return c.Secret }
func (c *client) GetRedirectURIs() []string          { return c.Redirect }
func (c *client) GetGrantTypes() fosite.Arguments    { return c.Grants }
func (c *client) GetResponseTypes() fosite.Arguments { return c.Responses }
func (c *client) GetScopes() fosite.Arguments        { return c.Scopes }
func (c *client) IsPublic() bool                     { return c.Public }
func (c *client) GetAudience() fosite.Arguments      { return c.Audience }

func (s *Store) GetClient(ctx context.Context, id string) (fosite.Client, error) {
	c := &client{ID: id}
	var grants, responses, scopes, audience string
	err := s.pool.QueryRow(ctx, `SELECT name, hashed_secret, public, grant_types, response_types, scopes, audience
		FROM sso_client WHERE client_id=$1`, id).
		Scan(&c.Name, &c.Secret, &c.Public, &grants, &responses, &scopes, &audience)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fosite.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get client %q: %w", id, err)
	}
	rows, err := s.pool.Query(ctx, `SELECT uri FROM sso_client_redirect WHERE client_id=$1 ORDER BY uri`, id)
	if err != nil {
		return nil, fmt.Errorf("get client %q redirects: %w", id, err)
	}
	defer rows.Close()
	for rows.Next() {
		var uri string
		if err := rows.Scan(&uri); err != nil {
			return nil, err
		}
		c.Redirect = append(c.Redirect, uri)
	}
	c.Grants, c.Responses, c.Scopes, c.Audience = strings.Fields(grants), strings.Fields(responses), strings.Fields(scopes), strings.Fields(audience)
	if len(c.Audience) == 0 {
		c.Audience = []string{id} // по умолчанию токен выдаётся для самого клиента
	}
	return c, rows.Err()
}

func (s *Store) ClientAssertionJWTValid(ctx context.Context, jti string) error {
	var known bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sso_client_assertion WHERE jti=$1 AND exp>now())`, jti).Scan(&known); err != nil {
		return err
	}
	if known {
		return fosite.ErrJTIKnown
	}
	return nil
}

func (s *Store) SetClientAssertionJWT(ctx context.Context, jti string, exp time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO sso_client_assertion (jti, exp) VALUES ($1,$2)
		ON CONFLICT (jti) DO UPDATE SET exp=EXCLUDED.exp`, jti, exp)
	return err
}

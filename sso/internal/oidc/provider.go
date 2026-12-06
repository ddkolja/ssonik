package oidc

import (
	"context"

	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/token/jwt"

	"dieza.net/sso/internal/config"
	"dieza.net/sso/internal/store"
)

// NewProvider собирает fosite: authorization code + PKCE, refresh, OIDC, revoke, introspect.
func NewProvider(cfg *config.Config, st *store.Store, keys *Keys) fosite.OAuth2Provider {
	keyGetter := func(ctx context.Context) (interface{}, error) { return keys.SigningKey(ctx) }
	fc := &fosite.Config{
		AccessTokenLifespan:         cfg.AccessTTL,
		RefreshTokenLifespan:        cfg.RefreshTTL,
		AuthorizeCodeLifespan:       cfg.CodeTTL,
		IDTokenLifespan:             cfg.IDTokenTTL,
		IDTokenIssuer:               cfg.Issuer,
		AccessTokenIssuer:           cfg.Issuer,
		GlobalSecret:                []byte(cfg.GlobalSecret),
		RefreshTokenScopes:          []string{"offline_access"},
		ScopeStrategy:               fosite.HierarchicScopeStrategy,
		AudienceMatchingStrategy:    fosite.DefaultAudienceMatchingStrategy,
		EnforcePKCEForPublicClients: true,
		JWTScopeClaimKey:            jwt.JWTScopeFieldString,
		ClientSecretsHasher:         secretHasher{},
	}
	strategy := &compose.CommonStrategy{
		CoreStrategy:               compose.NewOAuth2JWTStrategy(keyGetter, compose.NewOAuth2HMACStrategy(fc), fc),
		OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(keyGetter, fc),
		Signer:                     &jwt.DefaultSigner{GetPrivateKey: keyGetter},
	}
	return compose.Compose(fc, st, strategy,
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OAuth2PKCEFactory,
		compose.OAuth2TokenRevocationFactory,
		compose.OAuth2TokenIntrospectionFactory,
	)
}

// Package oidc содержит ключи подписи и OIDC-провайдер SSO.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v3"
)

// Keys хранит RSA-ключи подписи: активный (последний созданный) и прежние для JWKS.
type Keys struct {
	dir  string
	mu   sync.RWMutex
	priv *rsa.PrivateKey
	kid  string
	pubs map[string]*rsa.PublicKey
}

// LoadOrCreate читает oidc-<kid>.pem из dir; если ключей нет — создаёт. Активен самый новый по mtime.
// Параметр kid зарезервирован под принудительный выбор активного ключа.
func LoadOrCreate(dir, kid string) (*Keys, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k := &Keys{dir: dir, pubs: map[string]*rsa.PublicKey{}}
	files, _ := filepath.Glob(filepath.Join(dir, "oidc-*.pem"))
	var newest time.Time
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("ключ %s: не PEM", f)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("ключ %s: не RSA", f)
		}
		id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "oidc-"), ".pem")
		k.pubs[id] = &priv.PublicKey
		st, err := os.Stat(f)
		if err != nil {
			return nil, err
		}
		if k.priv == nil || st.ModTime().After(newest) || (id == kid && kid != "") {
			k.priv, k.kid, newest = priv, id, st.ModTime()
		}
	}
	if k.priv == nil {
		if _, err := k.generate(); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// generate создаёт новый ключ и делает его активным. Вызывать под k.mu (или до публикации).
func (k *Keys) generate() (string, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(priv.PublicKey.N.Bytes())
	kid := hex.EncodeToString(sum[:])[:16]
	path := filepath.Join(k.dir, "oidc-"+kid+".pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return "", err
	}
	k.priv, k.kid = priv, kid
	k.pubs[kid] = &priv.PublicKey
	return kid, nil
}

func (k *Keys) Current(context.Context) (interface{}, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.priv, nil
}

// SigningKey — активный ключ как JWK с kid: fosite кладёт kid в заголовок JWT, а kid и ключ
// берутся под одной блокировкой, поэтому всегда согласованы (в том числе при ротации).
func (k *Keys) SigningKey(context.Context) (interface{}, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return &jose.JSONWebKey{Key: k.priv, KeyID: k.kid, Algorithm: "RS256", Use: "sig"}, nil
}

func (k *Keys) KID() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.kid
}

// Rotate создаёт новый активный ключ; прежние остаются в JWKS.
func (k *Keys) Rotate() (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.generate()
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (k *Keys) JWKS() ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := struct {
		Keys []jwk `json:"keys"`
	}{Keys: []jwk{}}
	ids := make([]string, 0, len(k.pubs))
	for id := range k.pubs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		pub := k.pubs[id]
		out.Keys = append(out.Keys, jwk{
			Kty: "RSA", Use: "sig", Alg: "RS256", Kid: id,
			N: base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		})
	}
	return json.Marshal(out)
}

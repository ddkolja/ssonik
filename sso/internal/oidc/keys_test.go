package oidc

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type jwksDoc struct {
	Keys []struct{ Kty, Use, Alg, Kid string } `json:"keys"`
}

func readJWKS(t *testing.T, k *Keys) jwksDoc {
	t.Helper()
	b, err := k.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	var d jwksDoc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestKeysCreateSignVerifyRotate(t *testing.T) {
	dir := t.TempDir()
	k, err := LoadOrCreate(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "oidc-*.pem"))
	if len(files) != 1 {
		t.Fatalf("файлов ключа: %d", len(files))
	}
	st, _ := os.Stat(files[0])
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("права %v", st.Mode().Perm())
	}
	cur, err := k.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cur.(*rsa.PrivateKey); !ok {
		t.Fatalf("тип %T", cur)
	}
	d := readJWKS(t, k)
	if len(d.Keys) != 1 || d.Keys[0].Kid != k.KID() || d.Keys[0].Alg != "RS256" || d.Keys[0].Use != "sig" || d.Keys[0].Kty != "RSA" {
		t.Fatalf("jwks: %+v", d)
	}

	first := k.KID()
	newKid, err := k.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if newKid == first || k.KID() != newKid {
		t.Fatalf("после Rotate активен %s, ожидался %s", k.KID(), newKid)
	}
	if got := len(readJWKS(t, k).Keys); got != 2 {
		t.Fatalf("ключей в JWKS: %d", got)
	}

	// перезапуск: активным остаётся самый новый, старый остаётся в JWKS
	k2, err := LoadOrCreate(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if k2.KID() != newKid || len(readJWKS(t, k2).Keys) != 2 {
		t.Fatalf("после перезагрузки kid=%s", k2.KID())
	}
}

package config

import (
	"strings"
	"testing"
)

func TestLoadRequiresDatabaseAndSecret(t *testing.T) {
	t.Setenv("SSO_DATABASE_URL", "")
	t.Setenv("SSO_GLOBAL_SECRET", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SSO_DATABASE_URL не задан") {
		t.Fatalf("ожидалась ошибка про SSO_DATABASE_URL, получено %v", err)
	}
	t.Setenv("SSO_DATABASE_URL", "postgres://x")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SSO_GLOBAL_SECRET") {
		t.Fatalf("ожидалась ошибка про секрет, получено %v", err)
	}
	t.Setenv("SSO_GLOBAL_SECRET", strings.Repeat("s", 32))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://sso.dieza.net" {
		t.Fatalf("issuer = %q", c.Issuer)
	}
}

func TestIssuerMustBeHTTPSAndTrimmed(t *testing.T) {
	t.Setenv("SSO_DATABASE_URL", "postgres://x")
	t.Setenv("SSO_GLOBAL_SECRET", strings.Repeat("s", 32))
	t.Setenv("SSO_ISSUER", "http://sso.local")
	if _, err := Load(); err == nil {
		t.Fatal("http issuer должен отклоняться")
	}
	t.Setenv("SSO_ISSUER", "https://sso.example/")
	c, err := Load()
	if err != nil || c.Issuer != "https://sso.example" {
		t.Fatalf("issuer=%v err=%v", c, err)
	}
}

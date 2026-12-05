// Package config загружает конфигурацию SSO только из переменных окружения.
package config

import (
	"fmt"
	"os"
	"strings"
	"time"
)

type Config struct {
	Issuer, Listen, PublicURL string
	DatabaseURL, GlobalSecret string
	KeyDir, KeyID             string

	GoogleClientID, GoogleClientSecret                         string
	AppleClientID, AppleTeamID, AppleKeyID, ApplePrivateKeyPEM string
	TelegramBotToken, TelegramBotName                          string
	SMTPAddr, SMTPUser, SMTPPass, MailFrom                     string
	AccessTTL, RefreshTTL, CodeTTL, IDTokenTTL, SessionTTL     time.Duration
}

func Load() (*Config, error) {
	c := &Config{
		Issuer:             env("SSO_ISSUER", "https://sso.dieza.net"),
		PublicURL:          env("SSO_PUBLIC_URL", "https://sso.dieza.net"),
		Listen:             env("SSO_LISTEN", ":8150"),
		DatabaseURL:        os.Getenv("SSO_DATABASE_URL"),
		GlobalSecret:       os.Getenv("SSO_GLOBAL_SECRET"),
		KeyDir:             env("SSO_KEY_DIR", "/var/lib/dieza-sso/keys"),
		KeyID:              os.Getenv("SSO_KEY_ID"),
		GoogleClientID:     os.Getenv("SSO_GOOGLE_CLIENT_ID"),
		GoogleClientSecret: os.Getenv("SSO_GOOGLE_CLIENT_SECRET"),
		AppleClientID:      os.Getenv("SSO_APPLE_CLIENT_ID"),
		AppleTeamID:        os.Getenv("SSO_APPLE_TEAM_ID"),
		AppleKeyID:         os.Getenv("SSO_APPLE_KEY_ID"),
		ApplePrivateKeyPEM: os.Getenv("SSO_APPLE_PRIVATE_KEY"),
		TelegramBotToken:   os.Getenv("SSO_TELEGRAM_BOT_TOKEN"),
		TelegramBotName:    os.Getenv("SSO_TELEGRAM_BOT_NAME"),
		SMTPAddr:           env("SSO_SMTP_ADDR", "127.0.0.1:25"),
		SMTPUser:           os.Getenv("SSO_SMTP_USER"),
		SMTPPass:           os.Getenv("SSO_SMTP_PASS"),
		MailFrom:           env("SSO_MAIL_FROM", "no-reply@dieza.net"),
		AccessTTL:          envDur("SSO_ACCESS_TTL", 15*time.Minute),
		RefreshTTL:         envDur("SSO_REFRESH_TTL", 30*24*time.Hour),
		CodeTTL:            envDur("SSO_CODE_TTL", 5*time.Minute),
		IDTokenTTL:         envDur("SSO_ID_TOKEN_TTL", 15*time.Minute),
		SessionTTL:         envDur("SSO_SESSION_TTL", 30*24*time.Hour),
	}
	if c.DatabaseURL == "" {
		return nil, fmt.Errorf("SSO_DATABASE_URL не задан")
	}
	if len(c.GlobalSecret) < 32 {
		return nil, fmt.Errorf("SSO_GLOBAL_SECRET короче 32 символов")
	}
	if !strings.HasPrefix(c.Issuer, "https://") {
		return nil, fmt.Errorf("SSO_ISSUER должен быть https")
	}
	c.Issuer = strings.TrimRight(c.Issuer, "/")
	return c, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envDur(k string, def time.Duration) time.Duration {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

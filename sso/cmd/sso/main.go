// Command sso — сервер единого входа DIEZA.NET.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"dieza.net/sso/internal/config"
	"dieza.net/sso/internal/httpapi"
	"dieza.net/sso/internal/login"
	"dieza.net/sso/internal/mail"
	"dieza.net/sso/internal/oidc"
	"dieza.net/sso/internal/store"
)

// version задаётся при сборке: -ldflags "-X main.version=<git-хэш>".
var version = "dev"

const usage = `использование:
  sso version
  sso serve
  sso client add -id ID [-name N] [-public] -redirect URI [-redirect URI...] [-scopes "..."] [-audience A]
  sso client list
  sso key rotate     (после ротации перезапустите serve)`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "serve":
		err = serve()
	case "client":
		err = clientCmd(os.Args[2:])
	case "key":
		err = keyCmd(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func openStore(ctx context.Context, cfg *config.Config) (*store.Store, *pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("база недоступна: %w", err)
	}
	return store.New(pool, cfg.CodeTTL, cfg.AccessTTL, cfg.RefreshTTL), pool, nil
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	st, pool, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	keys, err := oidc.LoadOrCreate(cfg.KeyDir, cfg.KeyID)
	if err != nil {
		return err
	}
	srv := oidc.NewServer(cfg, st, keys)
	lh := login.NewHandler(cfg, st, &mail.SMTP{Addr: cfg.SMTPAddr, User: cfg.SMTPUser, Pass: cfg.SMTPPass, From: cfg.MailFrom})
	handler := httpapi.New(httpapi.Options{
		Secure: strings.HasPrefix(cfg.Issuer, "https://"),
		OIDC: httpapi.Handlers{
			Discovery: srv.Discovery, JWKS: srv.JWKS, Authorize: srv.Authorize, Token: srv.Token,
			UserInfo: srv.UserInfo, Revoke: srv.Revoke, Introspect: srv.Introspect, Logout: srv.Logout,
		},
		Mount: func(r chi.Router) { lh.Routes(r) },
	})
	hs := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	slog.Info("sso listening on " + cfg.Listen)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func clientCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, pool, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	switch args[0] {
	case "list":
		list, err := st.ListClients(ctx)
		if err != nil {
			return err
		}
		for _, c := range list {
			kind := "confidential"
			if c.Public {
				kind = "public"
			}
			fmt.Printf("%s\t%s\t%s\t%s\n", c.ID, kind, strings.Join(c.Redirects, ","), c.Scopes)
		}
		return nil
	case "add":
		fs := flag.NewFlagSet("client add", flag.ContinueOnError)
		var spec store.ClientSpec
		var redirects multi
		fs.StringVar(&spec.ID, "id", "", "id клиента")
		fs.StringVar(&spec.Name, "name", "", "название")
		fs.BoolVar(&spec.Public, "public", false, "public-клиент (PKCE, без секрета)")
		fs.Var(&redirects, "redirect", "redirect URI (можно несколько)")
		fs.StringVar(&spec.Scopes, "scopes", "", "scopes через пробел")
		fs.StringVar(&spec.Audience, "audience", "", "audience через пробел (по умолчанию — id клиента)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		spec.Redirects = redirects
		secret, err := st.CreateClient(ctx, spec)
		if err != nil {
			return err
		}
		fmt.Println("клиент создан:", spec.ID)
		if secret != "" {
			fmt.Println("client_secret (показывается один раз):", secret)
		}
		return nil
	}
	return errors.New(usage)
}

func keyCmd(args []string) error {
	if len(args) == 0 || args[0] != "rotate" {
		return errors.New(usage)
	}
	dir := os.Getenv("SSO_KEY_DIR")
	if dir == "" {
		dir = "/var/lib/dieza-sso/keys"
	}
	keys, err := oidc.LoadOrCreate(dir, "")
	if err != nil {
		return err
	}
	kid, err := keys.Rotate()
	if err != nil {
		return err
	}
	fmt.Println("новый ключ:", kid, "— перезапустите сервис, прежние ключи остаются в JWKS")
	return nil
}

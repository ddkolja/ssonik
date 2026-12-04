# План реализации: SSO DIEZA.NET + OMR как OIDC-клиент

> Источник: `docs/sso-declarative.md` (коммит `081cef4`, автор er.ivanov) в репозитории
> `ddkolja/ssonik`. План прочитан целиком; ниже — проверенные факты, уточнения к нему и
> пошаговая реализация. Статус: план, ничего не реализовано.

## Goal

Сделать `sso.dieza.net` единственной точкой входа DIEZA.NET (OIDC: authorization code + PKCE,
RS256 ID/access JWT, refresh с ротацией, revoke, discovery, JWKS; вход через Google, Apple,
Telegram Login Widget и одноразовую ссылку по почте) и перевести OMR на него как
обычного OIDC-клиента, сохранив обратную совместимость через `OMR_SSO_MODE=legacy`, а Atlas в
OMR перевести в декларативный режим (`schema.hcl` + `atlas schema apply`, отдельный канал
data-миграций).

## Проверенный контекст (read-only, 04.12.2026)

- `/Users/nikolai/Coding/ssonik` — git-репозиторий `git@github.com:ddkolja/ssonik.git` (private),
  в нём только `docs/sso-declarative.md`. Go-кода нет.
- `/Users/nikolai/Coding/omr` — рабочая копия `git@github.com:ddkolja/dieza-omr.git`, ветка `main`
  на `5fff985`, дерево чистое. Go 1.27.4, chi v5.1.0, pgx v5.7.2, juice, Atlas.
- Текущая аутентификация OMR (прочитано): `go/internal/api/sso.go` принимает 4 механизма
  (`omr_account`, `sid` HMAC `DIEZA_SID_SECRET`, `dn_sso` HMAC `OMR_SSO_SECRET`, `Bearer`);
  `auth_handlers.go` содержит редирект на `https://dieza.net/login`, Telegram Login Widget
  (проверка HMAC без сортировки ключей — баг), Apple id_token по JWKS, `newToken` — годовой
  HMAC-Bearer, `cookieValue` — cookie `omr_account` на 180 дней; `auth.go` — `withAuth`,
  `withAuthPage` → `https://dieza.net/login?next=...`; `login.go` — страница с тремя кнопками.
- БД OMR: `account`, `account_identity(account_id, provider, subject, email, email_verified,
  last_login)` (миграции 007/008), `api_token`, `entitlement`, `score`, `run`, `correction`,
  `audit_log`. Миграции 001–008, `atlas.hcl` (versioned, `migrations/`), `atlas.sum`.
- Деплой OMR: GitHub Actions (`main` → прод автоматически), `sniper` (137.74.113.227),
  `/opt/dieza-omr`, systemd `dieza-omr-api`/`dieza-omr-worker`, PostgreSQL 19 на :5433
  (базы `dieza_omr`, `crm`, `crm_test`; `dieza_sso` ещё нет), nginx, postfix active,
  certbot есть, `atlas` v1.4.2-canary, Xcode 27.2.
- Модули: `github.com/ory/fosite` v0.49.0, `github.com/markbates/goth` v1.82.0,
  `github.com/go-chi/chi/v5` v5.5.0 доступны через proxy.golang.org.

## Уточнения к исходному плану (прочитать до начала работ)

1. **В goth v1.82.0 нет провайдера Telegram.** В каталоге `providers/` его нет (есть google,
   apple, yandex, vk и др.). Telegram Login Widget реализуется в SSO вручную (проверка
   `hash = hex(HMAC-SHA256(data, sha256(bot_token)))` по ключам в **лексикографическом** порядке,
   `auth_date` не старше 24 ч). Код OMR `verifyTelegram` для этого не копировать: там ключи не
   сортируются, проверка почти всегда ложна. goth используется только для Google и Apple.
2. **Мобильное приложение — прямой public-клиент SSO (`omr-ios`, PKCE).** Список клиентов в
   исходном плане (`omr-ios — public, PKCE, redirect scoreomr://auth/callback`) это подтверждает.
   Строка «обмен кода на короткоживущий токен OMR» заменяется стандартным OIDC: приложение
   получает access+refresh у SSO, OMR принимает access-JWT как `Bearer` и проверяет подпись/`iss`/`aud`
   по JWKS SSO. Это убирает годовой HMAC-токен без нового хранилища в OMR.
3. **Декларативный Atlas — только стандартная сборка Atlas**, не Community (в Community нет
   `schema lint/plan/validate`, но `schema apply` есть; на сервере и локально стоит стандартная
   v1.4.2-canary). Data-миграции не требуют Pro: это отдельный каталог SQL + собственный ledger,
   который применяет `deploy/data-migrate.sh`.
4. **Репозиторий для `sso/`.** По умолчанию — этот репозиторий (`ssonik`), путь `sso/`, как в
   документе. OMR-изменения — в `omr`. Если преподаватель требует всё в `dieza-omr`, перенос
   `sso/` в корень OMR не меняет код (модуль самодостаточный); это решение фиксируется в P0-01.

## Архитектура

SSO — отдельный Go-модуль `sso/` (chi + fosite + pgx, своя БД `dieza_sso` на :5433),
самостоятельный systemd-сервис `dieza-sso` за nginx-вхостом `sso.dieza.net`. OMR остаётся
владельцем своих аккаунтов и данных: при входе SSO подтверждает личность (ID token), OMR
находит/создаёт аккаунт по `('sso', sub)`, кладёт локальную cookie `omr_account` и дальше
работает как раньше; приложение ходит в OMR с access-JWT SSO. Старый вход (`sid`, `dn_sso`,
Telegram/Apple в OMR) остаётся под флагом `OMR_SSO_MODE=legacy` до проверки на проде.

## Раскладка

```
ssonik/
  docs/sso-declarative.md          # исходное ТЗ (не менять)
  sso/
    go.mod  go.sum  Makefile  README.md  .env.example  .gitignore
    schema.hcl                     # единственный источник истины схемы SSO
    cmd/sso/main.go                # serve | client add|list | key rotate
    internal/config/config.go
    internal/oidc/{provider,keys,authorize,token,handlers,session}.go
    internal/store/{store.go,schema.sql,store_test.go}
    internal/login/{goth.go,telegram.go,email.go,resolve.go,handlers.go,pages.go}
    internal/mail/smtp.go
    internal/httpapi/{router.go,middleware.go}
    data/001_import_legacy_identities.sql
    deploy/{dieza-sso.service,nginx-sso.conf,deploy.sh}
omr/
  go/internal/auth/oidc.go (+ oidc_test.go)
  go/internal/api/{auth_handlers.go,auth.go,sso.go,login.go,server.go,legacy_sso.go}
  go/internal/config/config.go
  go/internal/service/account.go
  go/internal/db/{db.go,queries/mappers/account.xml}
  app/static/{index.html,login.html,account.js,ui.js}
  apple/ScoreOMR/{Account.swift,API.swift}
  data/001_link_sso_identities.sql
  deploy/data-migrate.sh
  schema.hcl (фаза 10)
```

## Правила для исполнителя

- TDD в каждой кодовой задаче: сначала тест → `go test` падает (обычно `undefined: ...`) →
  минимальная реализация → тест зелёный → коммит. Коммиты Conventional Commits
  (`feat(sso): ...`, `feat(omr): ...`), один смысловой шаг на коммит.
- `gofmt -l .` пусто, `go vet ./...` без предупреждений, `go test ./...` зелёный.
- Не использовать `git add -A` (в OMR бывают чужие незакоммиченные файлы). Секреты — только
  в `/opt/dieza-sso/.env` / `/opt/dieza-omr/.env`, в git и чат не попадают.
- OMR: разработка в ветке `feat/sso-oidc`, PR. **Push в `main` автоматически выкладывает прод**
  (`docs/CICD.md`); мердж в main — только в согласованное окно.
- Прод-изменения (создание БД, DNS, nginx, systemd, миграции) выполняются только после
  подтверждения владельца; результат считается готовым только после проверки на живом проде.

---

## Phase 0 — решения, доступы, предусловия

### P0-01. Зафиксировать раскладку `sso/`
- **Действие:** подтвердить у владельца/преподавателя: `sso/` живёт в `ssonik` (по умолчанию) или
  в `omr`. Записать решение в `sso/README.md` (раздел «Где живёт код»).
- **Проверка:** `test -f /Users/nikolai/Coding/ssonik/sso/README.md && grep -q "Раскладка" ...`.

### P0-02. Инвентаризация секретов и доступов
- **Действие:** собрать (вне git, в менеджере секретов/чате владельца): Google OAuth client
  (id/secret, redirect `https://sso.dieza.net/login/google/callback`), Apple Services ID + Team ID
  + Key ID + `.p8`, Telegram bot token/username, SMTP параметры (по умолчанию `127.0.0.1:25`),
  DNS-доступ Cloudflare для `sso.dieza.net`, `sudo` на `sniper` для создания БД/юнита.
- **Проверка:** `ssh sniper 'sudo -n -u postgres psql -p 5433 -tAc "select 1"'` → `1`;
  `dig +short sso.dieza.net` пока пуст — фиксируем как внешнюю зависимость.

### P0-03. Локальная инфраструктура разработки
- **Действие:** создать тестовые БД SSO на :5433: `sso_dev`, `sso_test`
  (`sudo -u postgres createdb`), выдать роль `ubuntu`. Убедиться, что `atlas` в PATH.
- **Проверка:**
  ```sh
  ssh sniper 'sudo -n -u postgres psql -p 5433 -tAc "select datname from pg_database where datname like '\''dieza_sso%'\''"'
  ```
  ожидается строка `dieza_sso_dev` (и `dieza_sso_test`).

### P0-04. Клиенты SSO (данные)
- **Действие:** завести записи клиентов (после P2):

  | id | тип | redirect | scopes |
  |---|---|---|---|
  | `omr-web` | confidential | `https://omr.dieza.net/auth/callback` | `openid profile email offline_access` |
  | `omr-ios` | public | `scoreomr://auth/callback` | `openid profile email offline_access` |
  | `games` | confidential | `https://games.dieza.net/auth/callback` | `openid profile email` |
  | `store`, `tabs`, `notes` | confidential | свои `https://<svc>.dieza.net/auth/callback` | `openid profile email` |

  Секреты — случайные 32 байта, в БД только sha256; выдаются владельцу один раз.
- **Проверка:** `sso client list` печатает 6 строк без секретов.

### P0-05. Ветки и CI-заготовка
- **Действие:** в `ssonik` создать `.gitignore` (`sso/bin/`, `sso/.env`, `sso/*.pem`,
  `sso/keys/`, `.hermes/`), ветку `feat/sso-core`.
- **Проверка:** `git -C /Users/nikolai/Coding/ssonik status --short` пуст после коммита.

### P0-06. Telegram-бот и привязка домена
- **Действие:** у владельца получить существующий бот OMR или создать нового в BotFather
  (`/newbot`); выполнить `/setdomain` → `sso.dieza.net` (без привязанного домена Telegram Login
  Widget не отдаёт подпись); проверить `https://sso.dieza.net/login/telegram` как `data-auth-url`.
  Токен и username — в `/opt/dieza-sso/.env` (`SSO_TELEGRAM_BOT_TOKEN`, `SSO_TELEGRAM_BOT_NAME`),
  в git не попадают.
- **Проверка:** `curl -s https://api.telegram.org/bot$TOKEN/getMe | jq -r .result.username`
  печатает имя бота; в BotFather `/setdomain` показывает `sso.dieza.net` (скрин владельца, токен
  не выводить).

---

## Phase 1 — каркас SSO: конфиг, ключи, процесс

### P1-01. Модуль и зависимости
- **Файлы:** `sso/go.mod`, `sso/go.sum`.
- **Действие:**
  ```sh
  cd /Users/nikolai/Coding/ssonik/sso
  go mod init dieza.net/sso
  go get github.com/ory/fosite@v0.49.0 github.com/markbates/goth@v1.82.0 \
         github.com/go-chi/chi/v5@v5.5.0 github.com/jackc/pgx/v5@v5.7.2 gopkg.in/yaml.v3
  ```
- **Проверка:** `go list -m all | grep -E "fosite|goth|chi|pgx"` печатает ожидаемые версии.

### P1-02. Конфиг (тест → код)
- **Файлы:** `sso/internal/config/config.go`, `config_test.go`.
- **Тест сначала:** `TestLoadRequiresDatabaseAndSecret` — без env `Load()` возвращает ошибку
  `SSO_DATABASE_URL не задан`; с env — `Issuer == "https://sso.dieza.net"`.
- **Код:** структура и загрузка из env (только env; секретов в yaml нет):
  ```go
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
  	KeyDir, KeyID              string

  	GoogleClientID, GoogleClientSecret string
  	AppleClientID, AppleTeamID, AppleKeyID, ApplePrivateKeyPEM string
  	TelegramBotToken, TelegramBotName string

  	SMTPAddr, SMTPUser, SMTPPass, MailFrom string

  	AccessTTL, RefreshTTL, CodeTTL, IDTokenTTL, SessionTTL time.Duration
  }

  func Load() (*Config, error) {
  	c := &Config{
  		Issuer:      env("SSO_ISSUER", "https://sso.dieza.net"),
  		PublicURL:   env("SSO_PUBLIC_URL", "https://sso.dieza.net"),
  		Listen:      env("SSO_LISTEN", ":8150"),
  		DatabaseURL: os.Getenv("SSO_DATABASE_URL"),
  		GlobalSecret: os.Getenv("SSO_GLOBAL_SECRET"),
  		KeyDir:      env("SSO_KEY_DIR", "/var/lib/dieza-sso/keys"),
  		KeyID:       os.Getenv("SSO_KEY_ID"),
  		GoogleClientID: os.Getenv("SSO_GOOGLE_CLIENT_ID"),
  		GoogleClientSecret: os.Getenv("SSO_GOOGLE_CLIENT_SECRET"),
  		AppleClientID: os.Getenv("SSO_APPLE_CLIENT_ID"),
  		AppleTeamID: os.Getenv("SSO_APPLE_TEAM_ID"),
  		AppleKeyID: os.Getenv("SSO_APPLE_KEY_ID"),
  		ApplePrivateKeyPEM: os.Getenv("SSO_APPLE_PRIVATE_KEY"),
  		TelegramBotToken: os.Getenv("SSO_TELEGRAM_BOT_TOKEN"),
  		TelegramBotName: os.Getenv("SSO_TELEGRAM_BOT_NAME"),
  		SMTPAddr: env("SSO_SMTP_ADDR", "127.0.0.1:25"),
  		SMTPUser: os.Getenv("SSO_SMTP_USER"),
  		SMTPPass: os.Getenv("SSO_SMTP_PASS"),
  		MailFrom: env("SSO_MAIL_FROM", "no-reply@dieza.net"),
  		AccessTTL: envDur("SSO_ACCESS_TTL", 15*time.Minute),
  		RefreshTTL: envDur("SSO_REFRESH_TTL", 30*24*time.Hour),
  		CodeTTL: envDur("SSO_CODE_TTL", 5*time.Minute),
  		IDTokenTTL: envDur("SSO_ID_TOKEN_TTL", 15*time.Minute),
  		SessionTTL: envDur("SSO_SESSION_TTL", 30*24*time.Hour),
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

  func env(k, def string) string { if v := os.Getenv(k); v != "" { return v }; return def }
  func envDur(k string, def time.Duration) time.Duration {
  	v := os.Getenv(k); if v == "" { return def }
  	d, err := time.ParseDuration(v); if err != nil { return def }
  	return d
  }
  ```
- **Проверка:** `go test ./internal/config -v` → `PASS`.

### P1-03. Ключи RS256 + JWKS (тест → код)
- **Файлы:** `sso/internal/oidc/keys.go`, `keys_test.go`.
- **Тест сначала:** `TestKeysCreateSignVerifyRotate`: `LoadOrCreate(dir,"")` создаёт файл
  `oidc-<kid>.pem` с правами 0600; `Current(ctx)` — `*rsa.PrivateKey`; `JWKS()` содержит один
  ключ с `kid`, `alg=RS256`, `use=sig`; `Rotate()` добавляет второй ключ, `JWKS()` содержит два.
- **Код (полностью):**
  ```go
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
  	"os"
  	"path/filepath"
  	"sort"
  	"strings"
  	"sync"
  )

  type Keys struct {
  	dir   string
  	mu    sync.RWMutex
  	priv  *rsa.PrivateKey
  	kid   string
  	pubs  map[string]*rsa.PublicKey
  }

  func LoadOrCreate(dir, kid string) (*Keys, error) {
  	if err := os.MkdirAll(dir, 0o700); err != nil { return nil, err }
  	k := &Keys{dir: dir, pubs: map[string]*rsa.PublicKey{}}
  	files, _ := filepath.Glob(filepath.Join(dir, "oidc-*.pem"))
  	sort.Strings(files)
  	for _, f := range files {
  		b, err := os.ReadFile(f); if err != nil { return nil, err }
  		block, _ := pem.Decode(b)
  		if block == nil { return nil, fmt.Errorf("ключ %s: не PEM", f) }
  		key, err := x509.ParsePKCS8PrivateKey(block.Bytes); if err != nil { return nil, err }
  		priv, ok := key.(*rsa.PrivateKey); if !ok { return nil, fmt.Errorf("ключ %s: не RSA", f) }
  		id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "oidc-"), ".pem")
  		k.pubs[id] = &priv.PublicKey
  		k.priv, k.kid = priv, id
  	}
  	if k.priv == nil {
  		id, err := k.generate(); if err != nil { return nil, err }
  		k.kid = id
  	}
  	return k, nil
  }

  func (k *Keys) generate() (string, error) {
  	priv, err := rsa.GenerateKey(rand.Reader, 2048); if err != nil { return "", err }
  	der, err := x509.MarshalPKCS8PrivateKey(priv); if err != nil { return "", err }
  	sum := sha256.Sum256(priv.PublicKey.N.Bytes())
  	kid := hex.EncodeToString(sum[:])[:16]
  	path := filepath.Join(k.dir, "oidc-"+kid+".pem")
  	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
  		return "", err
  	}
  	k.priv, k.pubs[kid] = priv, &priv.PublicKey
  	return kid, nil
  }

  func (k *Keys) Current(context.Context) (interface{}, error) { k.mu.RLock(); defer k.mu.RUnlock(); return k.priv, nil }
  func (k *Keys) KID() string { k.mu.RLock(); defer k.mu.RUnlock(); return k.kid }

  type jwk struct {
  	Kty string `json:"kty"`
  	Use string `json:"use"`
  	Alg string `json:"alg"`
  	Kid string `json:"kid"`
  	N   string `json:"n"`
  	E   string `json:"e"`
  }

  func (k *Keys) JWKS() ([]byte, error) {
  	k.mu.RLock(); defer k.mu.RUnlock()
  	out := struct{ Keys []jwk `json:"keys"` }{}
  	ids := make([]string, 0, len(k.pubs))
  	for id := range k.pubs { ids = append(ids, id) }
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

  func (k *Keys) Rotate() (string, error) {
  	k.mu.Lock(); defer k.mu.Unlock()
  	return k.generate()
  }
  ```
  (в импорты добавьте `math/big`.)
- **Проверка:** `go test ./internal/oidc -run TestKeys -v` → `PASS`; `ls -l` на созданном файле
  показывает `-rw-------`.

### P1-04. main.go: serve + graceful shutdown (тест не нужен, проверка запуском)
- **Файлы:** `sso/cmd/sso/main.go`.
- **Действие:** `flag` подкоманды `serve`, `client`, `key`; `serve` грузит конфиг, пул pgx
  (`pgxpool.New`), ключи, store, provider, роутер, `http.Server{ReadHeaderTimeout: 10s}`;
  `signal.NotifyContext(SIGINT, SIGTERM)` → `srv.Shutdown(ctx 10s)`.
- **Проверка:** `SSO_DATABASE_URL=... SSO_GLOBAL_SECRET=$(openssl rand -hex 32) go run ./cmd/sso serve`
  → в лог `sso listening on :8150`; `curl -sf localhost:8150/healthz` → `{"ok":true}`; Ctrl-C
  завершает процесс с кодом 0.

---

## Phase 2 — схема БД SSO и хранилище fosite

### P2-01. `sso/schema.hcl` (декларативная схема)
- **Файлы:** `sso/schema.hcl`.
- **Действие:** полная схема (единственный источник истины):
  ```hcl
  schema "public" {}

  table "sso_client" {
    schema = schema.public
    column "id"            { type = text, null = false }
    column "name"          { type = text, null = false, default = "" }
    column "hashed_secret" { type = bytea, null = false }
    column "public"        { type = boolean, null = false, default = false }
    column "grant_types"   { type = text, null = false, default = "authorization_code" }
    column "response_types"{ type = text, null = false, default = "code" }
    column "scopes"        { type = text, null = false, default = "openid profile email offline_access" }
    column "audience"      { type = text, null = false, default = "" }
    column "created_at"    { type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.id] }
  }

  table "sso_client_redirect" {
    schema = schema.public
    column "client_id" { type = text, null = false }
    column "uri"       { type = text, null = false }
    primary_key { columns = [column.client_id, column.uri] }
    foreign_key "sso_client_redirect_client_fk" {
      columns     = [column.client_id]
      ref_columns = [table.sso_client.column.id]
      on_delete   = CASCADE
    }
  }

  table "sso_client_assertion" {
    schema = schema.public
    column "jti" { type = text, null = false }
    column "exp" { type = timestamptz, null = false }
    primary_key { columns = [column.jti] }
  }

  table "sso_user" {
    schema = schema.public
    column "id"            { type = uuid, null = false, default = sql("gen_random_uuid()") }
    column "legacy_wp_id"  { type = bigint, null = true }
    column "email"         { type = text, null = true }
    column "email_verified"{ type = boolean, null = false, default = false }
    column "name"          { type = text, null = false, default = "" }
    column "created_at"    { type = timestamptz, null = false, default = sql("now()") }
    column "updated_at"    { type = timestamptz, null = false, default = sql("now()") }
    column "deleted_at"    { type = timestamptz, null = true }
    primary_key { columns = [column.id] }
    index "sso_user_legacy_wp_id_key" { unique = true, columns = [column.legacy_wp_id] }
    index "sso_user_email_key"        { unique = true, columns = [column.email] }
  }

  table "sso_identity" {
    schema = schema.public
    column "provider"       { type = text, null = false }
    column "subject"        { type = text, null = false }
    column "user_id"        { type = uuid, null = false }
    column "email"          { type = text, null = true }
    column "email_verified" { type = boolean, null = false, default = false }
    column "created_at"     { type = timestamptz, null = false, default = sql("now()") }
    column "last_login"     { type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.provider, column.subject] }
    index "sso_identity_user_provider_key" { unique = true, columns = [column.user_id, column.provider] }
    index "sso_identity_email_idx" { columns = [column.email] }
    foreign_key "sso_identity_user_fk" { columns = [column.user_id], ref_columns = [table.sso_user.column.id], on_delete = CASCADE }
  }

  table "sso_login_token" {
    schema = schema.public
    column "token_hash" { type = bytea, null = false }
    column "email"      { type = text, null = false }
    column "expires_at" { type = timestamptz, null = false }
    column "used_at"    { type = timestamptz, null = true }
    column "created_at" { type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.token_hash] }
  }

  table "sso_session" {
    schema = schema.public
    column "token_hash" { type = bytea, null = false }
    column "user_id"    { type = uuid, null = false }
    column "csrf"       { type = text, null = false }
    column "created_at" { type = timestamptz, null = false, default = sql("now()") }
    column "expires_at" { type = timestamptz, null = false }
    primary_key { columns = [column.token_hash] }
    index "sso_session_user_idx" { columns = [column.user_id] }
    foreign_key "sso_session_user_fk" { columns = [column.user_id], ref_columns = [table.sso_user.column.id], on_delete = CASCADE }
  }

  table "sso_consent" {
    schema = schema.public
    column "user_id"   { type = uuid, null = false }
    column "client_id" { type = text, null = false }
    column "scopes"    { type = text, null = false }
    column "created_at"{ type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.user_id, column.client_id] }
  }

  table "sso_audit" {
    schema = schema.public
    column "id"         { type = uuid, null = false, default = sql("gen_random_uuid()") }
    column "created_at" { type = timestamptz, null = false, default = sql("now()") }
    column "event"      { type = text, null = false }
    column "actor"      { type = text, null = true }
    column "client_id"  { type = text, null = true }
    column "ip"         { type = text, null = true }
    column "user_agent" { type = text, null = true }
    column "details"    { type = jsonb, null = true }
    primary_key { columns = [column.id] }
  }

  # Таблицы fosite: единый набор колонок, различаются только назначением.
  table "sso_auth_code" {
    schema = schema.public
    column "signature"       { type = text, null = false }
    column "request_id"      { type = text, null = false }
    column "client_id"       { type = text, null = false }
    column "subject"         { type = text, null = false }
    column "requested_scope" { type = sql("text[]"), null = false, default = "{}" }
    column "granted_scope"   { type = sql("text[]"), null = false, default = "{}" }
    column "audience"        { type = sql("text[]"), null = false, default = "{}" }
    column "form"            { type = jsonb, null = false, default = "'{}'::jsonb" }
    column "session"         { type = jsonb, null = false }
    column "expires_at"      { type = timestamptz, null = false }
    column "invalidated"     { type = boolean, null = false, default = false }
    column "created_at"      { type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.signature] }
    index "sso_auth_code_request_idx" { columns = [column.request_id] }
  }

  table "sso_access_token" {
    schema = schema.public
    column "signature"       { type = text, null = false }
    column "request_id"      { type = text, null = false }
    column "client_id"       { type = text, null = false }
    column "subject"         { type = text, null = false }
    column "requested_scope" { type = sql("text[]"), null = false, default = "{}" }
    column "granted_scope"   { type = sql("text[]"), null = false, default = "{}" }
    column "audience"        { type = sql("text[]"), null = false, default = "{}" }
    column "form"            { type = jsonb, null = false, default = "'{}'::jsonb" }
    column "session"         { type = jsonb, null = false }
    column "expires_at"      { type = timestamptz, null = false }
    column "invalidated"     { type = boolean, null = false, default = false }
    column "created_at"      { type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.signature] }
    index "sso_access_token_request_idx" { columns = [column.request_id] }
    index "sso_access_token_expires_idx" { columns = [column.expires_at] }
  }

  table "sso_refresh_token" {
    schema = schema.public
    column "signature"       { type = text, null = false }
    column "request_id"      { type = text, null = false }
    column "client_id"       { type = text, null = false }
    column "subject"         { type = text, null = false }
    column "requested_scope" { type = sql("text[]"), null = false, default = "{}" }
    column "granted_scope"   { type = sql("text[]"), null = false, default = "{}" }
    column "audience"        { type = sql("text[]"), null = false, default = "{}" }
    column "form"            { type = jsonb, null = false, default = "'{}'::jsonb" }
    column "session"         { type = jsonb, null = false }
    column "expires_at"      { type = timestamptz, null = false }
    column "invalidated"     { type = boolean, null = false, default = false }
    column "created_at"      { type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.signature] }
    index "sso_refresh_token_request_idx" { columns = [column.request_id] }
  }

  table "sso_pkce" {
    schema = schema.public
    column "signature"       { type = text, null = false }
    column "request_id"      { type = text, null = false }
    column "client_id"       { type = text, null = false }
    column "subject"         { type = text, null = false, default = "" }
    column "requested_scope" { type = sql("text[]"), null = false, default = "{}" }
    column "granted_scope"   { type = sql("text[]"), null = false, default = "{}" }
    column "audience"        { type = sql("text[]"), null = false, default = "{}" }
    column "form"            { type = jsonb, null = false, default = "'{}'::jsonb" }
    column "session"         { type = jsonb, null = false }
    column "expires_at"      { type = timestamptz, null = false }
    column "invalidated"     { type = boolean, null = false, default = false }
    column "created_at"      { type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.signature] }
  }

  table "sso_oidc_request" {
    schema = schema.public
    column "authorize_code"  { type = text, null = false }
    column "request_id"      { type = text, null = false }
    column "client_id"       { type = text, null = false }
    column "subject"         { type = text, null = false, default = "" }
    column "requested_scope" { type = sql("text[]"), null = false, default = "{}" }
    column "granted_scope"   { type = sql("text[]"), null = false, default = "{}" }
    column "audience"        { type = sql("text[]"), null = false, default = "{}" }
    column "form"            { type = jsonb, null = false, default = "'{}'::jsonb" }
    column "session"         { type = jsonb, null = false }
    column "expires_at"      { type = timestamptz, null = false }
    column "invalidated"     { type = boolean, null = false, default = false }
    column "created_at"      { type = timestamptz, null = false, default = sql("now()") }
    primary_key { columns = [column.authorize_code] }
  }
  ```
  Примечание: `id` аудита — UUID, чтобы не заводить sequence, которым Atlas Community
  не управляет; числовой порядок для журнала не нужен.

### P2-02. Применить схему (dev)
- **Действие:**
  ```sh
  cd /Users/nikolai/Coding/ssonik/sso
  export SSO_DEV_DB="postgres://ubuntu@127.0.0.1:5433/dieza_sso_dev?sslmode=disable"
  atlas schema apply --url "$SSO_DEV_DB" --to file://schema.hcl --dev-url "$SSO_DEV_DB" --auto-approve
  ```
  (SSH-туннель на :5433 или запуск на `sniper`; локально подойдёт любой пустой PG.)
- **Проверка:** повторный `atlas schema apply ... --dry-run` печатает `-- Nothing to migrate`
  (или пустой план) и код 0.

### P2-03. Сгенерировать `sso/internal/store/schema.sql` для тестов
- **Действие:** `atlas schema inspect --url "$SSO_DEV_DB" --format '{{ sql . }}' > internal/store/schema.sql`;
  если `inspect --format sql` недоступен — `pg_dump --schema-only --no-owner --no-privileges`.
- **Проверка:** файл начинается с `CREATE TABLE`; `git diff` показывает новый файл.

### P2-04. Store: клиенты и assertion (тест → код)
- **Файлы:** `internal/store/store.go`, `store_test.go`; тест в отдельной БД
  (`SSO_TEST_DATABASE_URL`, `TestMain` применяет `schema.sql`).
- **Тест сначала:** `TestGetClient` вставляет клиента, читает, проверяет redirect URI,
  `GetHashedSecret`, `IsPublic`, scopes; `TestClientAssertionJWT` — первый вызов `nil`,
  второй `fosite.ErrJTIKnown`.
- **Код (полностью, образец для всех методов):**
  ```go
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
  	pool *pgxpool.Pool
  	codeTTL, accessTTL, refreshTTL, oidcTTL time.Duration
  }

  func New(pool *pgxpool.Pool, codeTTL, accessTTL, refreshTTL time.Duration) *Store {
  	return &Store{pool: pool, codeTTL: codeTTL, accessTTL: accessTTL, refreshTTL: refreshTTL, oidcTTL: 10 * time.Minute}
  }

  type client struct {
  	ID, Name string
  	Secret   []byte
  	Public   bool
  	Redirect []string
  	Grants   []string
  	Responses []string
  	Scopes   []string
  	Audience []string
  }

  func (c *client) GetID() string { return c.ID }
  func (c *client) GetHashedSecret() []byte { return c.Secret }
  func (c *client) GetRedirectURIs() []string { return c.Redirect }
  func (c *client) GetGrantTypes() fosite.Arguments { return c.Grants }
  func (c *client) GetResponseTypes() fosite.Arguments { return c.Responses }
  func (c *client) GetScopes() fosite.Arguments { return c.Scopes }
  func (c *client) IsPublic() bool { return c.Public }
  func (c *client) GetAudience() fosite.Arguments { return c.Audience }

  func fields(s string) []string { return strings.Fields(s) }

  func (s *Store) GetClient(ctx context.Context, id string) (fosite.Client, error) {
  	c := &client{ID: id}
  	var grants, responses, scopes, audience string
  	err := s.pool.QueryRow(ctx, `SELECT name, hashed_secret, public, grant_types, response_types, scopes, audience
  		FROM sso_client WHERE id=$1`, id).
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
  	c.Grants, c.Responses, c.Scopes, c.Audience = fields(grants), fields(responses), fields(scopes), fields(audience)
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
  ```

### P2-05. Store: токены fosite (тест → код)
- **Тест сначала:** `TestAuthorizeCodeOneUse` — создать код, прочитать, `Invalidate`, второй
  `Get` возвращает `fosite.ErrInvalidatedAuthorizeCode` и непустой requester.
- **Код:** единый набор колонок во всех таблицах токенов позволяет один helper:
  ```go
  type tokenRow struct {
  	requestID, clientID string
  	requestedScope, grantedScope, audience []string
  	form, session []byte
  	expiresAt time.Time
  	invalidated bool
  }

  const tokenCols = `request_id, client_id, requested_scope, granted_scope, audience, form, session, expires_at, invalidated`

  func (s *Store) insertToken(ctx context.Context, table, signature string, req fosite.Requester, ttl time.Duration) error {
  	form, err := json.Marshal(req.GetRequestForm())
  	if err != nil { return err }
  	sess, err := json.Marshal(req.GetSession())
  	if err != nil { return err }
  	_, err = s.pool.Exec(ctx, `INSERT INTO `+table+` (signature, `+tokenCols+`)
  		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
  		signature, req.GetID(), req.GetClient().GetID(), req.GetSession().GetSubject(),
  		[]string(req.GetRequestedScopes()), []string(req.GetGrantedScopes()), []string(req.GetGrantedAudience()),
  		form, sess, time.Now().Add(ttl))
  	return err
  }

  func (s *Store) getToken(ctx context.Context, table, signature string, session fosite.Session) (fosite.Requester, bool, error) {
  	var r tokenRow
  	err := s.pool.QueryRow(ctx, `SELECT `+tokenCols+` FROM `+table+` WHERE signature=$1`, signature).
  		Scan(&r.requestID, &r.clientID, &r.requestedScope, &r.grantedScope, &r.audience,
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
  	if err := json.Unmarshal(r.session, session); err != nil {
  		return nil, r.invalidated, fmt.Errorf("decode session: %w", err)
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
  ```
  Методы-обёртки (все — одна строка поверх helper):
  ```go
  func (s *Store) CreateAuthorizeCodeSession(ctx context.Context, sig string, req fosite.Requester) error {
  	return s.insertToken(ctx, "sso_auth_code", sig, req, s.codeTTL)
  }
  func (s *Store) GetAuthorizeCodeSession(ctx context.Context, sig string, sess fosite.Session) (fosite.Requester, error) {
  	req, inv, err := s.getToken(ctx, "sso_auth_code", sig, sess)
  	if err != nil { return req, err }
  	if inv { return req, fosite.ErrInvalidatedAuthorizeCode }
  	return req, nil
  }
  func (s *Store) InvalidateAuthorizeCodeSession(ctx context.Context, sig string) error {
  	_, err := s.pool.Exec(ctx, `UPDATE sso_auth_code SET invalidated=true WHERE signature=$1`, sig)
  	return err
  }
  func (s *Store) CreateAccessTokenSession(ctx context.Context, sig string, req fosite.Requester) error {
  	return s.insertToken(ctx, "sso_access_token", sig, req, s.accessTTL)
  }
  func (s *Store) GetAccessTokenSession(ctx context.Context, sig string, sess fosite.Session) (fosite.Requester, error) {
  	req, inv, err := s.getToken(ctx, "sso_access_token", sig, sess)
  	if err != nil { return req, err }
  	if inv { return nil, fosite.ErrNotFound }
  	return req, nil
  }
  func (s *Store) DeleteAccessTokenSession(ctx context.Context, sig string) error {
  	_, err := s.pool.Exec(ctx, `DELETE FROM sso_access_token WHERE signature=$1`, sig); return err
  }
  func (s *Store) CreateRefreshTokenSession(ctx context.Context, sig, accessSig string, req fosite.Requester) error {
  	return s.insertToken(ctx, "sso_refresh_token", sig, req, s.refreshTTL)
  }
  func (s *Store) GetRefreshTokenSession(ctx context.Context, sig string, sess fosite.Session) (fosite.Requester, error) {
  	req, inv, err := s.getToken(ctx, "sso_refresh_token", sig, sess)
  	if err != nil { return req, err }
  	if inv { return nil, fosite.ErrNotFound }
  	return req, nil
  }
  func (s *Store) DeleteRefreshTokenSession(ctx context.Context, sig string) error {
  	_, err := s.pool.Exec(ctx, `DELETE FROM sso_refresh_token WHERE signature=$1`, sig); return err
  }
  func (s *Store) RotateRefreshToken(ctx context.Context, requestID, sig string) error {
  	_, err := s.pool.Exec(ctx, `UPDATE sso_refresh_token SET invalidated=true
  		WHERE request_id=$1 AND signature<>$2`, requestID, sig)
  	return err
  }
  func (s *Store) RevokeAccessToken(ctx context.Context, requestID string) error {
  	_, err := s.pool.Exec(ctx, `UPDATE sso_access_token SET invalidated=true WHERE request_id=$1`, requestID); return err
  }
  func (s *Store) RevokeRefreshToken(ctx context.Context, requestID string) error {
  	_, err := s.pool.Exec(ctx, `UPDATE sso_refresh_token SET invalidated=true WHERE request_id=$1`, requestID); return err
  }
  // PKCE: те же три метода, таблица sso_pkce; имена из handler/pkce: CreatePKCERequestSession,
  // GetPKCERequestSession, DeletePKCERequestSession.
  // OIDC: таблица sso_oidc_request, ключ — authorize_code; CreateOpenIDConnectSession,
  // GetOpenIDConnectSession, DeleteOpenIDConnectSession.
  ```
  Замечание: `fosite.ErrInvalidatedAuthorizeCode` должен возвращаться **вместе** с requester —
  так требует интерфейс, иначе fosite не сможет отозвать выданный ранее access/refresh.
- **Проверка:** `go test ./internal/store -run 'TestAuthorizeCode|TestRefresh' -v` → `PASS`.

### P2-06. Store: сессии SSO, e-mail токены, resolutions
- **Файлы:** `internal/store/session.go`, `session_test.go`, `schema.sql`.
- **Методы:** `CreateSession(ctx, userID) (token, csrf string, err)`; `Session(ctx, token)
  (userID, csrf string, err)` (sha256 токена, проверка `expires_at`); `DeleteSession(ctx, token)`;
  `DeleteUserSessions(ctx, userID)`; `CreateLoginToken(ctx, email) (raw string, err)`;
  `ConsumeLoginToken(ctx, raw) (email string, err)` (одноразово, `UPDATE ... WHERE used_at IS NULL
  AND expires_at>now() RETURNING email`); `UpsertIdentity`, `FindUserByIdentity`,
  `FindUserByVerifiedEmail` (только `email_verified=true`), `CreateUserWithIdentity` (транзакция,
  при гонке — перечитать), `TouchIdentityLogin`, `User(ctx, id)`, `SetUserEmailVerified`.
- **Проверка:** `TestLoginTokenSingleUse`, `TestSessionExpiry` → `PASS`.

---

## Phase 3 — OIDC: provider, authorize, token, discovery

### P3-01. Provider на fosite (тест → код)
- **Файлы:** `internal/oidc/provider.go`, `provider_test.go`.
- **Код:**
  ```go
  func NewProvider(cfg *config.Config, st *store.Store, keys *Keys) fosite.OAuth2Provider {
  	keyGetter := func(ctx context.Context) (interface{}, error) { return keys.Current(ctx) }
  	fc := &fosite.Config{
  		AccessTokenLifespan:        cfg.AccessTTL,
  		RefreshTokenLifespan:       cfg.RefreshTTL,
  		AuthorizeCodeLifespan:      cfg.CodeTTL,
  		IDTokenLifespan:            cfg.IDTokenTTL,
  		IDTokenIssuer:              cfg.Issuer,
  		AccessTokenIssuer:          cfg.Issuer,
  		GlobalSecret:               []byte(cfg.GlobalSecret),
  		RefreshTokenScopes:         []string{"offline_access"},
  		ScopeStrategy:              fosite.HierarchicScopeStrategy,
  		AudienceMatchingStrategy:   fosite.DefaultAudienceMatchingStrategy,
  		EnforcePKCEForPublicClients: true,
  		SendDebugMessagesToClients: false,
  	}
  	strategy := &compose.CommonStrategy{
  		CoreStrategy: compose.NewOAuth2JWTStrategy(keyGetter, compose.NewOAuth2HMACStrategy(fc), fc),
  		OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(keyGetter, fc),
  		Signer: &jwt.DefaultSigner{GetPrivateKey: keyGetter},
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
  ```
- **Проверка:** `go build ./...`; тест `TestProviderEndpoints` проверяет, что провайдер
  обрабатывает `response_type=code` (фейковый authorize request).

### P3-02. Авторизация: сессия → authorize (тест → код)
- **Файлы:** `internal/oidc/authorize.go`, `authorize_test.go`.
- **Логика:** если cookie `sso_sid` не даёт пользователя — 302 на
  `/login?return_to=<полный исходный URL>`; `return_to` принимается только с тем же host
  (`sso.dieza.net`) и путём `/oauth2/auth`; иначе `/`. Иначе `NewAuthorizeRequest`, установить
  `openid.DefaultSession` (Subject, Claims с `sub/email/email_verified/name` + `Extra["roles"]`),
  `GrantScope` для всех запрошенных, `SetHandled(true)`, `NewAuthorizeResponse` +
  `WriteAuthorizeResponse`; ошибки — `WriteAuthorizeError`.
- **Тест:** без cookie → 302 `/login`; с cookie → 302 на `https://omr.dieza.net/auth/callback?code=...&state=...`.
- **Проверка:** `go test ./internal/oidc -run TestAuthorizeRedirect -v` → `PASS`.

### P3-03. Token endpoint (тест → код)
- **Файлы:** `internal/oidc/token.go`, `token_test.go`.
- **Код:**
  ```go
  func (p *Provider) Token(w http.ResponseWriter, r *http.Request) {
  	ctx := r.Context()
  	session := openid.NewDefaultSession()
  	ar, err := p.oauth.NewAccessRequest(ctx, r, session)
  	if err == nil {
  		var resp fosite.AccessResponder
  		resp, err = p.oauth.NewAccessResponse(ctx, ar)
  		if err == nil {
  			p.oauth.WriteAccessResponse(ctx, w, ar, resp)
  			return
  		}
  	}
  	if ar != nil {
  		p.oauth.WriteAccessError(ctx, w, ar, err)
  		return
  	}
  	w.Header().Set("Content-Type", "application/json")
  	w.WriteHeader(http.StatusBadRequest)
  	_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
  }
  ```
- **Тест:** полный code+PKCE обмен: authorize → code → token → access/ID/refresh; повторный
  обмен того же code → `invalid_grant`; неверный `code_verifier` → `invalid_grant`; refresh grant
  выдаёт новую пару и старый refresh становится недействительным.
- **Проверка:** `go test ./internal/oidc -run TestCodePKCE -v` → `PASS`.

### P3-04. Discovery, JWKS, userinfo, revoke, introspect, logout
- **Файлы:** `internal/oidc/handlers.go`, `handlers_test.go`.
- **Действие:**
  - `/.well-known/openid-configuration` — JSON из `cfg.Issuer` + endpoints (см. ниже).
  - `/oauth2/keys` — `keys.JWKS()`.
  - `/userinfo` — Bearer → `IntrospectToken(ctx, token, fosite.AccessToken, openid.NewDefaultSession())`;
    нет/битый токен → 401 `WWW-Authenticate: Bearer`; нет scope `openid` → 403; ответ —
    `claims.ToMap()` (`sub`, `email`, `email_verified`, `name`, `roles`).
  - `/oauth2/revoke` — `NewRevocationRequest` + `WriteRevocationResponse` (всегда 200 на валидный запрос).
  - `/oauth2/introspect` — `NewIntrospectionRequest` + `WriteIntrospectionResponse` (только
    confidential-клиенты; public — 401).
  - `/logout` — `id_token_hint`, `post_logout_redirect_uri` (allowlist: `*.dieza.net` https и
    `scoreomr://`), `state`; удалить `sso_sid`, 302.
  - Discovery JSON: `issuer`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`,
    `jwks_uri`, `end_session_endpoint`, `revocation_endpoint`, `introspection_endpoint`,
    `scopes_supported:["openid","profile","email","offline_access"]`,
    `response_types_supported:["code"]`, `grant_types_supported:["authorization_code","refresh_token"]`,
    `subject_types_supported:["public"]`, `id_token_signing_alg_values_supported:["RS256"]`,
    `code_challenge_methods_supported:["S256"]`,
    `token_endpoint_auth_methods_supported:["client_secret_basic","client_secret_post","none"]`.
- **Проверка:** `go test ./internal/oidc -run 'TestDiscovery|TestUserInfo|TestRevoke' -v` → `PASS`;
  `curl -s localhost:8150/.well-known/openid-configuration | jq -e '.issuer=="https://sso.dieza.net"'`.

### P3-05. Роутер и middleware
- **Файлы:** `internal/httpapi/router.go`, `middleware.go`.
- **Действие:** chi: `middleware.RequestID`, `RealIP`, `Recoverer`, `Logger` (slog), security
  headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy`, HSTS на https), body limit 1 MiB,
  `GET /healthz`, все OIDC/login маршруты. Rate limit на `/login/email/send` и `/oauth2/token` —
  простой token bucket в памяти (10/мин на IP) + `limit_req` в nginx.
- **Проверка:** `go test ./internal/httpapi -run TestRouter` → 200 на `/healthz`, 404 на `/nope`.

---

## Phase 4 — вход: Google, Apple, Telegram, почта; сессии и страницы

### P4-01. Google через goth
- **Файлы:** `internal/login/goth.go`, `goth_test.go`.
- **Действие:** `google.New(cfg.GoogleClientID, cfg.GoogleClientSecret,
  cfg.PublicURL+"/login/google/callback", "email")`; `gothic.Store` — подписанная HMAC-cookie
  (`SSO_GLOBAL_SECRET`), `MaxAge 600`, `SameSite=Lax`; маршруты `GET /login/google` →
  `gothic.BeginAuthHandler`, `GET /login/google/callback` → `gothic.CompleteUserAuth`.
  `return_to` — отдельная cookie `sso_return_to` (host-only), проверяется на allowlist.
  Email Google считать подтверждённым (`email_verified` из `RawData`, при отсутствии — true).
- **Проверка:** unit-тест на allowlist `return_to` (evil.com → `/`); сборка. Живой вход — smoke
  на проде после деплоя (P6-06).

### P4-02. Apple через goth (web)
- **Файлы:** `internal/login/goth.go` (дополнить), `goth_test.go`.
- **Действие:** `apple.New(cfg.AppleClientID, clientSecretJWT, cfg.PublicURL+"/login/apple/callback", "name email")`;
  client secret — ES256 JWT (Team ID + Key ID + `.p8` из env), кэш 5 минут. Callback — `POST`
  (`form_post`), `gothic.CompleteUserAuth`; relay-адрес `@privaterelay.appleid.com` — `email_verified=false`
  для склейки по почте.
- **Проверка:** unit-тест подписи client secret (ES256, `iss=teamID`, `aud=https://appleid.apple.com`,
  `sub=clientID`); живой вход — только при наличии Apple-креденшелов (P0-02).

### P4-03. Telegram Login Widget вручную
- **Файлы:** `internal/login/telegram.go`, `telegram_test.go`.
- **Код:**
  ```go
  func VerifyTelegram(params url.Values, botToken string, now time.Time) (*TelegramUser, error) {
  	data := make(map[string]string, len(params))
  	for k, v := range params {
  		if k != "hash" && len(v) > 0 { data[k] = v[0] }
  	}
  	keys := make([]string, 0, len(data))
  	for k := range data { keys = append(keys, k) }
  	sort.Strings(keys)
  	lines := make([]string, len(keys))
  	for i, k := range keys { lines[i] = k + "=" + data[k] }
  	secret := sha256.Sum256([]byte(botToken))
  	mac := hmac.New(sha256.New, secret[:])
  	mac.Write([]byte(strings.Join(lines, "\n")))
  	if !hmac.Equal([]byte(params.Get("hash")), []byte(hex.EncodeToString(mac.Sum(nil)))) {
  		return nil, errors.New("telegram: неверная подпись")
  	}
  	ts, err := strconv.ParseInt(data["auth_date"], 10, 64)
  	if err != nil || now.Sub(time.Unix(ts, 0)) > 24*time.Hour || now.Sub(time.Unix(ts, 0)) < -5*time.Minute {
  		return nil, errors.New("telegram: устаревшая auth_date")
  	}
  	id, err := strconv.ParseInt(data["id"], 10, 64)
  	if err != nil || id <= 0 { return nil, errors.New("telegram: нет id") }
  	name := strings.TrimSpace(data["first_name"] + " " + data["last_name"])
  	if name == "" { name = data["username"] }
  	return &TelegramUser{ID: id, Name: name}, nil
  }
  ```
  - **Разметка виджета (страница `/login`):**
    ```html
    <script async src="https://telegram.org/js/telegram-widget.js?22"
            data-telegram-login="<SSO_TELEGRAM_BOT_NAME>" data-size="large"
            data-radius="12" data-request-access="write"
            data-auth-url="https://sso.dieza.net/login/telegram"></script>
    ```
    Telegram сам редиректит на `data-auth-url` с `id,first_name,last_name,username,photo_url,
    auth_date,hash`; поля `last_name/username/photo_url` могут отсутствовать — не падать.
    `subject` для `sso_identity` — десятичный `id`, `name` — `first_name + " " + last_name`
    (fallback `username`).
  - **Проверка:** `go test ./internal/login -run TestTelegram` — корректная подпись проходит,
    перестановка ключей/просроченная дата/битый hash/отсутствие `hash` — отказ; после деплоя —
    живой вход реальным Telegram-аккаунтом (владелец), повторный вход даёт тот же `sso_user.id`.

### P4-04. Вход по почте (одноразовая ссылка)
- **Файлы:** `internal/login/email.go`, `email_test.go`, `internal/mail/smtp.go`.
- **Действие:** `POST /login/email/send` (email + return_to): нормализация (trim, lower),
  токен 32 байта base64url, в БД sha256, TTL 15 мин; ответ всегда 200 «Если адрес есть, письмо
  отправлено» (без перечисления аккаунтов). Письмо — текстовый шаблон со ссылкой
  `cfg.PublicURL + "/login/email/verify?token=" + raw`. `GET /login/email/verify` — consumo →
  `resolveAccount("email", normalizedEmail, email, true, "")` → сессия → 302 return_to.
  SMTP: `net/smtp` (STARTTLS если объявлен, AUTH если задан), from `cfg.MailFrom`; ошибка
  отправки логируется, наружу не раскрывается.
- **Проверка:** `TestEmailTokenSingleUse`, `TestEmailTokenExpired` (подмена времени), `TestEmailTemplate`
  (ссылка содержит https://sso.dieza.net) → `PASS`.

### P4-05. resolveAccount: склейка только по подтверждённой почте
- **Файлы:** `internal/login/resolve.go`, `resolve_test.go`.
- **Правила (по порядку):** 1) `('provider','subject')` есть → тот же user, обновить `last_login`;
  2) `email_verified && email != ""` и у существующего user `email_verified=true` с той же
  нормализованной почтой → привязать identity к нему; 3) иначе создать user + identity в одной
  транзакции (гонка: перечитать по identity). Никогда не склеивать по неподтверждённой почте.
  `sub` для SSO — `sso_user.id` (UUID), legacy WP id — отдельное поле.
- **Проверка:** `TestResolveByVerifiedEmail`, `TestResolveNoLinkByUnverifiedEmail`,
  `TestResolveRace` (две горутины) → `PASS`.

### P4-06. Страницы входа и сессия
- **Файлы:** `internal/login/pages.go`, `internal/login/handlers.go`, `internal/oidc/session.go`.
- **Действие:** `/login` — HTML (как OMR login, без внешних зависимостей): кнопки Google
  (если настроен), Apple (если настроен), Telegram Login Widget (`data-auth-url=.../login/telegram`),
  форма почты; `return_to` в скрытом поле и cookie. `GET /login/telegram` — verify → resolve →
  сессия. Сессия: cookie `sso_sid` (32 байта base64url, HttpOnly, Secure, SameSite=Lax,
  host-only `sso.dieza.net`, `MaxAge=SessionTTL`), CSRF-токен в `sso_session.csrf`; на POST проверять
  `csrf` из формы/заголовка. `GET /logout` и `/login/logout`.
- **Проверка:** `go test ./internal/login -run TestSessionCookie` (HttpOnly/Secure/Path/MaxAge) → `PASS`.

---

## Phase 5 — сквозной тест SSO и сборка

### P5-01. E2E-тест полного OIDC-цикла (httptest + тестовая БД)
- **Файлы:** `internal/oidc/e2e_test.go`.
- **Сценарий:** поднять `httptest.NewServer(router)`, вставить клиента `omr-web` (secret, redirect
  `https://omr.dieza.net/auth/callback`) и пользователя с сессией; выполнить:
  1. `GET /oauth2/auth?response_type=code&client_id=omr-web&redirect_uri=...&scope=openid+profile+email+offline_access&state=s1&nonce=n1&code_challenge=...&code_challenge_method=S256`
     с cookie `sso_sid` → 302 на redirect с `code`.
  2. `POST /oauth2/token` (client_secret_basic, `code`, `code_verifier`) → 200, есть
     `access_token`, `id_token`, `refresh_token`; `id_token` проверяется по JWKS тестового сервера
     (`iss`, `aud`, `nonce`, `sub`, `email`).
  3. Повторный обмен code → 400 `invalid_grant`.
  4. `POST /oauth2/token grant_type=refresh_token` → новая пара; старый refresh → `invalid_grant`.
  5. `GET /userinfo` с access → `sub` пользователя; после `POST /oauth2/revoke` → 401.
- **Проверка:** `SSO_TEST_DATABASE_URL=... go test ./internal/oidc -run TestE2E -v` → `PASS`.

### P5-02. Локальный прогон сервера
- **Действие:** `make db` (создать dev-БД + применить `schema.hcl` + сид клиентов), `make run`.
- **Проверка:**
  ```sh
  curl -sf localhost:8150/healthz
  curl -s localhost:8150/.well-known/openid-configuration | jq -r .issuer
  curl -s localhost:8150/oauth2/keys | jq -e '.keys[0].kid'
  ```

### P5-03. Makefile
- **Файлы:** `sso/Makefile`.
- **Действие:** цели `build` (`go build -o bin/sso ./cmd/sso`), `test` (`go test ./...`),
  `vet`, `fmt`, `schema` (apply HCL + sql dump), `db` (create + schema + seed clients), `run`.
- **Проверка:** `make build test vet fmt` — код 0, `bin/sso` существует.

---

## Phase 6 — деплой SSO на `sniper`

### P6-01. Пользователь, каталоги, БД
- **Действие (после подтверждения владельца):**
  ```sh
  ssh sniper '
    sudo useradd --system --home /var/lib/dieza-sso --shell /usr/sbin/nologin dieza-sso || true
    sudo install -d -o dieza-sso -g dieza-sso -m 0700 /var/lib/dieza-sso /var/lib/dieza-sso/keys
    sudo install -d -o root -g root -m 0755 /opt/dieza-sso
    sudo -u postgres psql -p 5433 -c "CREATE DATABASE dieza_sso OWNER dieza_sso" || true
  '
  ```
  `.env` (`/opt/dieza-sso/.env`, 0600 root): `SSO_DATABASE_URL`, `SSO_GLOBAL_SECRET`,
  `SSO_TELEGRAM_BOT_TOKEN`, Google/Apple, SMTP. Значения — из P0-02, в чат не печатать.
- **Проверка:** `ssh sniper 'sudo -u postgres psql -p 5433 -tAc "select datname from pg_database where datname='\''dieza_sso'\''"'` → `dieza_sso`;
  `ssh sniper 'sudo stat -c "%U %a" /opt/dieza-sso/.env'` → `root 600`.

### P6-02. Сборка и установка бинарника
- **Действие:** `cd sso && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/sso-linux ./cmd/sso`
  (fosite/goth чистый Go, CGO не нужен); `scp` на сервер, `install -m 0755` в `/opt/dieza-sso/sso`,
  предыдущий — `.prev`.
- **Проверка:** `ssh sniper '/opt/dieza-sso/sso version'` (добавить подкоманду `version`,
  печатает git-хэш) → код 0; `file /opt/dieza-sso/sso` → `ELF 64-bit LSB ... x86-64`.

### P6-03. systemd
- **Файлы:** `sso/deploy/dieza-sso.service`.
- **Действие:**
  ```ini
  [Unit]
  Description=Dieza SSO (OIDC)
  After=network-online.target postgresql@19-main.service
  Wants=network-online.target

  [Service]
  Type=simple
  User=dieza-sso
  Group=dieza-sso
  WorkingDirectory=/opt/dieza-sso
  EnvironmentFile=/opt/dieza-sso/.env
  ExecStart=/opt/dieza-sso/sso serve
  Restart=on-failure
  RestartSec=3
  NoNewPrivileges=true
  PrivateTmp=true
  ProtectSystem=strict
  ReadWritePaths=/var/lib/dieza-sso
  LimitNOFILE=4096

  [Install]
  WantedBy=multi-user.target
  ```
  Установить, `daemon-reload`, `enable --now`.
- **Проверка:** `ssh sniper 'systemctl is-active dieza-sso'` → `active`;
  `ssh sniper 'journalctl -u dieza-sso -n 20 --no-pager'` без `panic|fatal`.

### P6-04. nginx-вхост и DNS
- **Файлы:** `sso/deploy/nginx-sso.conf`.
- **Действие:** скопировать стиль `omr.dieza.net` (proxy на `127.0.0.1:8150`, TLS, HSTS,
  `limit_req_zone $binary_remote_addr zone=sso_login:10m rate=10r/m` для `/login/email/send`,
  `/oauth2/token`; `client_max_body_size 1m`; `proxy_set_header X-Forwarded-For/Proto`).
  DNS `sso.dieza.net` → A/AAAA на сервер (Cloudflare, прокси включён) — делает владелец.
- **Проверка:**
  ```sh
  dig +short sso.dieza.net          # непусто
  curl -sI https://sso.dieza.net/healthz | head -1   # HTTP/2 200
  curl -s https://sso.dieza.net/.well-known/openid-configuration | jq -r .issuer
  ```
  ожидается `https://sso.dieza.net`.

### P6-05. Сертификат
- **Действие:** `sudo certbot --nginx -d sso.dieza.net --non-interactive --agree-tos -m <email>`
  (или добавить в существующий renew-hook). Проверить автопродление `certbot renew --dry-run`.
- **Проверка:** `echo | openssl s_client -connect sso.dieza.net:443 -servername sso.dieza.net 2>/dev/null | openssl x509 -noout -dates` — не истёк.

### P6-06. Применить схему на проде и завести клиентов
- **Действие:**
  ```sh
  ssh sniper 'cd /opt/dieza-sso && SSO_DATABASE_URL=... atlas schema apply --url "$SSO_DATABASE_URL" --to file://schema.hcl --dev-url "$SSO_DEV_DB" --dry-run'
  ssh sniper '... atlas schema apply ... --auto-approve'
  /opt/dieza-sso/sso client add --id omr-web --redirect https://omr.dieza.net/auth/callback --secret-stdin
  /opt/dieza-sso/sso client add --id omr-ios --public --redirect scoreomr://auth/callback
  ```
  Секрет `omr-web` сохранить в менеджер секретов и в `/opt/dieza-omr/.env` (`OMR_SSO_CLIENT_SECRET`).
- **Проверка:** `ssh sniper '/opt/dieza-sso/sso client list'` → `omr-web`, `omr-ios`;
  `curl -s https://sso.dieza.net/oauth2/keys | jq '.keys|length'` → ≥1.

### P6-07. Живой smoke входа
- **Действие:** владелец в браузере открывает `https://sso.dieza.net/login`, входит Google/Telegram/
  почтой; в журнале — `login ok`, в БД — `sso_user`/`sso_identity` (без вывода почт в чат).
- **Проверка:** `ssh sniper 'sudo -u postgres psql -p 5433 -d dieza_sso -tAc "select count(*) from sso_user"'`
  ≥1; повторный вход не создаёт дубль (тот же `sso_user.id`); Telegram-виджет возвращает на
  `sso.dieza.net` с валидной подписью и создаёт `sso_identity(provider='telegram')`.

---

## Phase 7 — OMR как OIDC-клиент (ветка `feat/sso-oidc`)

### P7-01. Конфиг OMR
- **Файлы:** `go/internal/config/config.go`, `config_test.go`, `config.yaml`, `.env.example`.
- **Действие:** поля `SSOIssuer`, `SSOClientID`, `SSOClientSecret`, `SSORedirectURL`, `SSOScopes`
  (string, space-separated), `SSOMode`; env `OMR_SSO_ISSUER`, `OMR_SSO_CLIENT_ID`,
  `OMR_SSO_CLIENT_SECRET`, `OMR_SSO_REDIRECT_URL`, `OMR_SSO_SCOPES`, `OMR_SSO_MODE` (default
  `legacy`), `OMR_LEGACY_SSO` (bool). Валидация: при `SSOMode=oidc` обязательны issuer/client id/
  secret/redirect. `config.yaml` — только несекретные (issuer, client_id, redirect, scopes, mode).
- **Проверка:** `go test ./internal/config -run TestSSOMode` → `PASS`.

### P7-02. OIDC-клиент OMR (тест → код)
- **Файлы:** `go/internal/auth/oidc.go`, `oidc_test.go`.
- **Код (ядро):**
  ```go
  type Client struct {
  	Issuer, ClientID, ClientSecret, RedirectURL, Scopes string
  	http *http.Client
  	mu sync.Mutex
  	disc *Discovery
  	discAt time.Time
  	keys map[string]*rsa.PublicKey
  	keysAt time.Time
  }

  type Discovery struct {
  	Issuer, AuthorizationEndpoint, TokenEndpoint, UserInfoEndpoint, JWKSURI, EndSessionEndpoint string
  }

  type Claims struct {
  	Subject string `json:"sub"`
  	Email string `json:"email"`
  	EmailVerified bool `json:"email_verified"`
  	Name string `json:"name"`
  	Issuer string `json:"iss"`
  	Audience json.RawMessage `json:"aud"`
  	ExpiresAt int64 `json:"exp"`
  	Nonce string `json:"nonce"`
  }

  func (c *Client) discovery(ctx context.Context) (*Discovery, error) {
  	// GET issuer + "/.well-known/openid-configuration", кэш 1 час
  }
  func (c *Client) AuthCodeURL(state, nonce, verifier string) (string, error) {
  	d, err := c.discovery(context.Background())
  	...
  	q := url.Values{
  		"response_type": {"code"}, "client_id": {c.ClientID},
  		"redirect_uri": {c.RedirectURL}, "scope": {c.Scopes},
  		"state": {state}, "nonce": {nonce},
  		"code_challenge": {pkceChallenge(verifier)}, "code_challenge_method": {"S256"},
  	}
  	return d.AuthorizationEndpoint + "?" + q.Encode(), nil
  }
  func (c *Client) Exchange(ctx context.Context, code, verifier string) (*TokenResponse, error)
  func (c *Client) VerifyIDToken(ctx context.Context, raw, nonce string) (*Claims, error)
  func (c *Client) VerifyAccessToken(ctx context.Context, raw string) (*Claims, error)
  func (c *Client) EndSessionURL(idTokenHint, postLogout string) (string, error)
  func PKCEVerifier() (string, error) // 32 байта base64url
  ```
  `Verify*`: split JWT, `kid` → JWKS, `rsa.VerifyPKCS1v15(SHA256)`, `iss == c.Issuer`,
  `aud` содержит `c.ClientID` (строка или массив), `exp > now`, для ID token — `nonce` равен
  ожидаемому; для access token дополнительно scope `openid` (claim `scp`, строка или массив).
- **Тест:** `httptest` IdP с discovery/JWKS/token; `TestVerifyIDTokenWrongNonce/Aud/Iss/Expiry`
  → ошибки; `TestAuthCodeURLHasPKCE` → `code_challenge_method=S256`.
- **Проверка:** `go test ./internal/auth -v` → `PASS`.

### P7-03. Хендлеры OMR: login/callback/logout (тест → код)
- **Файлы:** `go/internal/api/auth_handlers.go`, `auth.go`, `sso.go`, `login.go`, `server.go`,
  `legacy_sso.go`, `identity_test.go`, `server_test.go`.
- **Действие:**
  - `handleAuthLogin`: `legacy` — прежний редирект; `oidc` — сгенерировать state/nonce/verifier,
    положить cookie `omr_oidc_state` (JSON + HMAC `OMR_SECRET`, HttpOnly, Secure, Lax, MaxAge 600,
    Path `/auth`), 302 на `AuthCodeURL`.
  - `GET /auth/callback` (новый маршрут): проверить state из cookie, обменять code+verifier,
    проверить ID token (`nonce`), `svc.AccountByOIDC(ctx, sub, email, verified, name)`, поставить
    `omr_account` (как сейчас, 180 дней), очистить state-cookie, 302 на `next` (allowlist
    `https://omr.dieza.net` и относительные пути).
  - `handleAuthLogout`: удалить `omr_account`, 302 на `EndSessionURL("", "https://omr.dieza.net/")`.
  - `accountFromRequest`: `omr_account` → локальный; `Bearer` → SSO access-JWT (`VerifyAccessToken`)
    или legacy api_token; `sid`/`dn_sso` — только в `legacy`.
  - `withAuthPage`: в `oidc` — `/auth/login?next=...`, в `legacy` — прежний `dieza.net/login`.
  - `login.go`: одна кнопка «Войти через DIEZA.NET» → `/auth/login?next=/`; Telegram/Apple-кнопки
    убрать (провайдеры на странице SSO).
- **Тест:** `TestAuthCallbackSetsCookie` (фейковый IdP), `TestAuthCallbackRejectsBadState/Nonce/Aud`,
  `TestAccountFromRequestSSOBearer`, `TestAccountFromRequestLegacyOffInOIDCMode`,
  `TestLogoutClearsCookies` (обновить ожидания: `sid`/`dn_sso` чистятся только в legacy).
- **Проверка:** `go test ./internal/api -run 'TestAuth|TestAccountFrom' -v` → `PASS`.

### P7-04. Сервис/БД: аккаунт по SSO-sub, привязка по подтверждённой почте
- **Файлы:** `go/internal/service/account.go`, `go/internal/db/db.go`,
  `go/internal/db/queries/mappers/account.xml`.
- **Действие:** `Service.AccountByOIDC(ctx, subject, email string, verified bool, name string)`:
  `GetAccountByIdentity("sso", subject)`; иначе при `verified` — `GetAccountByIdentityEmailVerified(email)`
  (SQL ниже) и `BindIdentity`; иначе `CreateAccountWithIdentity("sso", subject, nil, name)`.
  Добавить запрос `update_identity` (`email`, `email_verified`, `last_login=now()`) и вызывать его
  при каждом входе.
  ```xml
  <select id="find_identity_email">
    SELECT a.id, coalesce(a.dieza_uid,0) AS dieza_uid, a.display_name, a.is_admin, a.created_at, a.deleted_at
    FROM account_identity i JOIN account a ON a.id=i.account_id
    WHERE i.email=$1 AND i.email_verified AND a.deleted_at IS NULL
    ORDER BY a.id LIMIT 1
  </select>
  <update id="update_identity">
    UPDATE account_identity SET email=$3, email_verified=$4, last_login=now()
    WHERE provider=$1 AND subject=$2
  </update>
  ```
- **Проверка:** `go test ./internal/service -run TestAccountByOIDC` и
  `go test ./internal/db -run TestIdentityEmail` (тестовая БД) → `PASS`.

### P7-05. Статичный UI
- **Файлы:** `app/static/{index.html,login.html,account.js,ui.js}`.
- **Действие:** login.html — одна кнопка; index.html — ссылки «Войти/Выйти» остаются;
  account.js — при 401 на `/api/me` показывает «Войти» (как сейчас); `?v=` у изменённых js/css
  поднять в том же коммите (правило AGENTS.md).
- **Проверка:** `git diff --stat` показывает `index.html` и `login.html`; `grep -c "auth/login"
  app/static/index.html` = 1.

### P7-06. Тесты и гейт OMR
- **Действие:** `cd go && gofmt -l .` пусто; `go vet ./...`; `go test ./...`;
  `OMR_TEST_DATABASE_URL=postgres://.../dieza_omr_test?sslmode=disable make check` (полный гейт).
- **Проверка:** все три команды — код 0; в `smoke` — реальный upload→recognize на тестовой БД.

---

## Phase 8 — раскатка OMR: legacy → oidc → удаление старого

### P8-01. Выкладка в `legacy`
- **Действие:** PR с кодом P7, но `OMR_SSO_MODE` на проде не задан (default `legacy`); мердж в
  `main` → Actions деплой. Проверить, что старый вход работает как раньше.
- **Проверка:** `ssh sniper 'systemctl is-active dieza-omr-api dieza-omr-worker'` → оба `active`;
  `curl -s https://omr.dieza.net/health` → `{"ok":true}`; владелец входит старым способом и
  видит свои проекты.

### P8-02. Включение oidc на проде
- **Действие:** добавить в `/opt/dieza-omr/.env` `OMR_SSO_MODE=oidc`, `OMR_SSO_ISSUER`,
  `OMR_SSO_CLIENT_ID=omr-web`, `OMR_SSO_CLIENT_SECRET`, `OMR_SSO_REDIRECT_URL=https://omr.dieza.net/auth/callback`,
  `OMR_SSO_SCOPES="openid profile email offline_access"`; `systemctl restart dieza-omr-api`.
- **Проверка:** в браузере `/` без сессии → 302 `https://sso.dieza.net/oauth2/auth?...`; вход →
  возврат на `/auth/callback` → cookie `omr_account` → проекты на месте; в журнале нет ошибок
  `oidc`.

### P8-03. Проверка приложения
- **Действие:** собрать iOS-ветку (P11) или прогнать `curl`-сценарий: получить access-JWT
  через SSO, вызвать `GET /api/me` с `Authorization: Bearer <access>` → 200 с тем же аккаунтом.
- **Проверка:** `curl -s -H "Authorization: Bearer $ACCESS" https://omr.dieza.net/api/me | jq -r .name`.

### P8-04. Удаление legacy (отдельная выкладка)
- **Действие:** после 2 недель стабильного `oidc`: удалить `legacy_sso.go`, ветки `sid`/`dn_sso`,
  `/auth/telegram`, `/auth/apple`, `OMR_SSO_SECRET`/`DIEZA_SID_SECRET`/`TELEGRAM_BOT_TOKEN` из
  `/opt/dieza-omr/.env`; `OMR_SSO_MODE` убрать. Обновить тесты (удалить legacy-ожидания).
- **Проверка:** `grep -rn "dn_sso\|DIEZA_SID_SECRET" go/` пусто; `go test ./...` зелёный;
  прод-health 200; вход через SSO работает.

---

## Phase 9 — данные: legacy-идентичности, привязка, слияние дублей

### P9-01. Импорт идентичностей WordPress в SSO
- **Файлы:** `sso/data/001_import_legacy_identities.sql`.
- **Действие:** на WP-хосте выгрузить CSV (`wp db query "SELECT ID,user_email,display_name FROM tFI_users"`,
  плюс Telegram-метку `dieza_tg_id` из `tFI_usermeta`) — без паролей и без вывода в чат.
  Загрузить в `sso_legacy_import(wp_id bigint, email text, name text, telegram_id bigint)`;
  ```sql
  INSERT INTO sso_user (legacy_wp_id, email, email_verified, name)
  SELECT wp_id, nullif(lower(btrim(email)), ''), false, coalesce(name,'')
  FROM sso_legacy_import WHERE wp_id > 0
  ON CONFLICT (legacy_wp_id) DO NOTHING;

  INSERT INTO sso_identity (provider, subject, user_id, email, email_verified)
  SELECT 'telegram', telegram_id::text, u.id, null, false
  FROM sso_legacy_import l JOIN sso_user u ON u.legacy_wp_id = l.wp_id
  WHERE l.telegram_id > 0
  ON CONFLICT (provider, subject) DO NOTHING;
  ```
- **Проверка:** счётчики до/после (`select count(*) from sso_user`), отчёт без почт;
  повторный запуск не создаёт дублей (`ON CONFLICT`).

### P9-02. Скрипт data-миграций SSO
- **Файлы:** `sso/deploy/data-migrate.sh`.
- **Действие:** ledger `data_migration(name text pk, sha256 text, applied_at timestamptz)`;
  скрипт берёт `data/*.sql` по порядку, пропускает применённые, каждый файл — в транзакции
  (`psql -v ON_ERROR_STOP=1 --single-transaction`), записывает имя+sha256. Только вперёд.
- **Проверка:** двойной запуск → второй печатает `nothing to apply`; изменение файла после
  применения → ошибка checksum.

### P9-03. Привязка OMR-аккаунтов к SSO-sub
- **Файлы:** `omr/data/001_link_sso_identities.sql`.
- **Действие (на сервере, обе БД на :5433):**
  ```sh
  psql -d dieza_sso -Atc "COPY (SELECT i.provider, i.subject, u.legacy_wp_id, i.email, i.email_verified
    FROM sso_identity i JOIN sso_user u ON u.id=i.user_id) TO STDOUT WITH CSV" \
  | psql -d dieza_omr -c "CREATE TEMP TABLE sso_link(provider text, subject text, legacy_wp_id bigint, email text, email_verified boolean); COPY sso_link FROM STDIN WITH CSV;"
  ```
  Затем SQL: привязать `('sso', subject)` к OMR-аккаунту по `('telegram', subject)` (текущие
  аккаунты — telegram после миграции 008), иначе по `account.dieza_uid = legacy_wp_id`, иначе по
  подтверждённой почте из `account_identity`. `INSERT ... ON CONFLICT DO NOTHING`.
- **Проверка:** `SELECT count(*) FROM account_identity WHERE provider='sso'` > 0; выборочно:
  один человек, вошедший Telegram и Google, получает один OMR-аккаунт (ручной сценарий на копии БД).

### P9-04. MergeAccounts (дубли)
- **Файлы:** `go/internal/db/merge.go`, `merge_test.go`; data-скрипт вызывает SQL-функцию/процедуру
  или Go-команду `sso`-? Нет: команда в OMR `go run ./cmd/...` не нужна — делаем SQL-транзакцию
  в data-скрипте `002_merge_duplicate_accounts.sql` с явным списком пар, утверждённым владельцем.
- **Действие:** для каждой пары (keep, drop): перенести `score.account_id`, `run` (через score),
  `correction.account_id`, `entitlement.account_id`, `api_token.account_id`, `audit_log.account_id`,
  `account_identity.account_id`; `deleted_at=now()` у drop (не hard delete); всё в одной транзакции.
  Предварительный отчёт — `SELECT` со счётчиками, без почт.
- **Проверка:** тест на копии БД: после merge все проекты/запуски/права видны в keep; drop soft-deleted;
  `go test ./internal/db -run TestMergeAccounts`.

### P9-05. Прод-применение данных (по слову владельца)
- **Действие:** бэкап (`pg_dump -Fc dieza_omr`, `pg_dump -Fc dieza_sso`), запуск data-скриптов,
  отчёт до/после (число аккаунтов, привязанных, слитых), затем проверка входа.
- **Проверка:** владелец входит двумя способами и видит один аккаунт; число дублей уменьшилось
  ровно на число слитых пар.

---

## Phase 10 — декларативный Atlas в OMR (независимая выкладка)

### P10-01. Зафиксировать baseline из migrations
- **Действие:** на пустой dev-БД (`dieza_omr_dev`) применить `migrations/001..008`:
  ```sh
  cd /Users/nikolai/Coding/omr
  OMR_ATLAS_DATABASE_URL="$DEV" OMR_ATLAS_DEV_URL="$DEV" make migrate mode=apply
  atlas schema inspect --url "$DEV" --schema public --format '{{ hcl . }}' > schema.hcl
  ```
- **Проверка:** `atlas schema apply --url "$DEV" --to file://schema.hcl --dev-url "$DEV" --dry-run`
  → пустой план.

### P10-02. Сверить с прод-схемой
- **Действие:** `atlas schema diff --from "postgres://.../dieza_omr" --to file://schema.hcl --dev-url "$DEV"`
  (read-only) — план должен быть пустым, кроме `atlas_schema_revisions`.
- **Проверка:** diff пуст (или только `atlas_schema_revisions`, который исключается `--exclude`).

### P10-03. Переключить деплой на `schema apply`
- **Файлы:** `atlas.hcl`, `deploy/atlas-migrate.sh`, `deploy/ci/ci-deploy.sh`,
  `.github/workflows/ci-cd.yml`, `deploy/ci/migration-lint.sh`, `tests/migrate.sh`.
- **Действие:** `atlas.hcl` — для `prod`: `src = "file://schema.hcl"`, `dev = getenv("OMR_ATLAS_DEV_URL")`,
  `url`, `exclude = ["atlas_schema_revisions"]`; `release` — `atlas schema apply --env prod
  --dry-run` → лог/гейт → `--auto-approve`. CI: вместо `migration-lint` — `atlas schema diff`
  между `schema.hcl` и эфемерной БД, куда применён `schema.hcl`; `migrations/` остаются
  замороженными (001–008, не применяются).
- **Проверка:** в CI — `atlas schema apply` на пустую тестовую БД создаёт схему, `go test ./...`
  проходит; прод-выкладка: dry-run пуст, сервис healthy.

### P10-04. Data-канал OMR
- **Файлы:** `deploy/data-migrate.sh`, `data/README.md`.
- **Действие:** тот же ledger (`data_migration`), `data/*.sql` только вперёд, отдельная команда
  (не часть автовыкладки; запускается вручную после выкладки кода).
- **Проверка:** `sh deploy/data-migrate.sh --status` печатает применённые и ожидающие.

### P10-05. Документация
- **Файлы:** `docs/DATABASE.md` (раздел 2), `docs/CICD.md`, `AGENTS.md`, `docs/trouble.md`.
- **Действие:** описать `schema.hcl` как источник истины, baseline, запрет новых versioned
  миграций (только data), гейт на разрушающие изменения (dry-run + approval), откат «код —
  из `.pre-<sha>`, схема — вперёд».
- **Проверка:** `grep -n "schema.hcl" docs/DATABASE.md` находит раздел.

---

## Phase 11 — iOS (отдельный релиз App Store)

### P11-01. SSO-вход в приложении
- **Файлы:** `apple/ScoreOMR/Account.swift`, `apple/ScoreOMR/API.swift`.
- **Действие:** `signInSSO()`: сгенерировать verifier/challenge, `ASWebAuthenticationSession` на
  `https://sso.dieza.net/oauth2/auth?response_type=code&client_id=omr-ios&redirect_uri=scoreomr://auth/callback&scope=openid+profile+email+offline_access&state=...&nonce=...&code_challenge=...&code_challenge_method=S256`;
  callback `scoreomr://auth/callback?code=...`; `POST /oauth2/token` (public client, code+verifier);
  access в память, refresh в Keychain. `signInApple` (нативный) удалить; кнопка «Войти через
  DIEZA.NET» открывает SSO-страницу, где есть Apple.
- **Проверка:** `xcodebuild -project apple/ScoreOMR.xcodeproj -scheme ScoreOMR -destination 'platform=macOS' build`
  → `BUILD SUCCEEDED`; ручной вход на симуляторе/устройстве (владелец).

### P11-02. Refresh и 401
- **Файлы:** `apple/ScoreOMR/Account.swift`, `API.swift`.
- **Действие:** при 401 (`APIError.code == "login"`) — refresh grant; неудача — разлогин.
  `signOut` — `POST /oauth2/revoke` + очистка Keychain.
- **Проверка:** build + сценарий: access истёк (подменить TTL в тестовом IdP) → приложение
  обновляет токен без повторного входа.

### P11-03. Release
- **Действие:** архив/upload — только владелец (подпись, App Store Connect). Проверить
  `apple/upload.sh` не менялся.
- **Проверка:** TestFlight-сборка установлена, вход через SSO работает (владелец).

---

## Phase 12 — документация, CI, мониторинг

### P12-01. CI для SSO
- **Файлы:** `sso/.github/workflows/ci.yml` (если репозиторий `ssonik` — workflow в корне).
- **Действие:** postgres:19 service + `atlas schema apply` + `go vet` + `go test`; paths
  `sso/**`; без деплоя (деплой SSO — вручную до отдельного решения).
- **Проверка:** первый PR — зелёный.

### P12-02. README SSO
- **Файлы:** `sso/README.md`.
- **Действие:** запуск локально, env, схема, клиенты, деплой, ротация ключей, ротация секрета
  клиента, диагностика (`journalctl`, discovery/JWKS curl).
- **Проверка:** новый человек по README поднимает сервис на `sso_dev`.

### P12-03. OMR docs / AGENTS
- **Файлы:** `docs/ARCHITECTURE.md`, `docs/trouble.md`, `docs/worklog.md`, `AGENTS.md`.
- **Действие:** описать SSO-клиент, флаг `OMR_SSO_MODE`, где лежат ключи; запись в worklog о
  выкладках; правило «секреты SSO только в env».
- **Проверка:** `grep -n "OMR_SSO_MODE" docs/*.md` находит.

### P12-04. Мониторинг
- **Действие:** healthchecks (sso `/healthz`, OMR `/health`), проверка `journalctl` на
  `invalid_client|invalid_grant|panic`; алерт в Telegram-бот OMR при 5xx SSO (опционально).
- **Проверка:** `curl -s https://sso.dieza.net/healthz` → `{"ok":true}` раз в сутки по cron
  (или внешний uptime-монитор).

---

## Общая проверка (Definition of Done)

- `cd sso && go build ./... && go vet ./... && go test ./...` — код 0.
- `cd omr/go && go test ./...` и `OMR_TEST_DATABASE_URL=... make check` — код 0.
- `curl -s https://sso.dieza.net/.well-known/openid-configuration | jq -r .issuer` →
  `https://sso.dieza.net`; `/oauth2/keys` отдаёт ≥1 ключ.
- Полный OIDC-цикл на проде: `/` → SSO login → callback → `omr_account` → проекты; повторный вход
  не создаёт новый аккаунт.
- Приложение получает access+refresh у SSO, `/api/me` с Bearer отвечает 200; refresh работает.
- `OMR_SSO_MODE=legacy` и `oidc` оба проходят тесты; после переключения старый вход удалён
  отдельной выкладкой.
- Atlas: `schema.hcl` воспроизводит схему OMR на пустой БД; `atlas schema apply --dry-run` на
  проде пуст; data-канал отдельный.
- Документация обновлена, секреты не в git.

## Риски, компромиссы, открытые вопросы

- **fosite v0.49 + JWT access tokens.** Refresh-токены остаются HMAC (GlobalSecret); при его
  ротации нужен `RotatedGlobalSecrets` или принудительный релогин. Решение: секрет менять только
  с перекрытием.
- **goth без Telegram** (см. уточнение 1) — ручная проверка; тесты обязательны, иначе подпись
  легко сделать неверной, как в текущем OMR.
- **Apple web-вход** требует Services ID, домена в Apple Developer и `.p8`; без креденшелов
  фаза 4-02 не проверяема — iOS-требование App Store закрывается наличием Apple на странице SSO.
- **Почта**: доставляемость зависит от SPF/DKIM домена `dieza.net` и локального postfix;
  письма шлём с `no-reply@dieza.net`, ответы — в поддержку.
- **DNS/Cloudflare** `sso.dieza.net` — внешняя зависимость (владелец); без записи TLS не выпустить.
- **Раскатка OMR**: push в `main` = автодеплой; разработка только в ветке/PR. Откат —
  `.pre-<sha>` бинарники в CI, схема вперёд.
- **Данные**: слияние аккаунтов — только по явному списку пар и после бэкапа; soft delete,
  не hard delete. Импорт WP — без паролей, почты в чат не выводить.
- **Декларативный Atlas**: `schema apply` умеет разрушать; обязательны dry-run, ревью плана,
  `--exclude atlas_schema_revisions`, expand/contract. Atlas Community не поддерживает
  `schema lint/plan` — используется стандартная сборка (лицензия Atlas MSA, без `atlas login`
  в CI).
- **Открытые вопросы:** (1) где физически живёт `sso/` — `ssonik` или `dieza-omr` (P0-01);
  (2) кто предоставляет Google/Apple/Telegram/SMTP-креды и когда; (3) нужен ли отдельный
  домен `sso.dieza.net` или вход на `dieza.net/login` (документ говорит `sso.dieza.net`);
  (4) судьба данных WordPress-пользователей без почты/Telegram (только импорт, без паролей);
  (5) объём фазы 9: привязка всех OMR-аккаунтов или только активных — решает владелец;
  (6) iOS-поток: прямой SSO-клиент (предложено) vs «короткий токен OMR» (строка в исходном
  плане) — нужен выбор до P11.

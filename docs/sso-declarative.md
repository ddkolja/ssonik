# План: SSO для DIEZA.NET и декларативные миграции Atlas в OMR

## Summary

- Новый сервис **SSO** на Go (fosite) — единая точка входа для OMR, Games, Store, Tabs, Notes и мобильных клиентов. Своя PostgreSQL-база. **Вход выполняет сам SSO**: Google (OIDC), Telegram (Login Widget), Mail (одноразовая ссылка). Внешнего сервиса входа и федерации нет. Стандартный OIDC: authorization code + PKCE, ID token, refresh, revoke, discovery, JWKS.
- OMR перестаёт доверять самодельным cookie `sid` / `dn_sso` и общим HMAC-секретам: становится обычным OIDC-клиентом, локальная сессия `omr_account` остаётся, но её источник — подписанный ID token SSO.
- Atlas в OMR переводится в полностью декларативный режим: `schema.hcl` — единственный источник истины, на проде `atlas schema apply` вместо `migrate apply`. История `migrations/001–008` замораживается, появляется отдельный канал data-миграций и гейт на разрушающие изменения.
- Роли библиотек: **fosite** — сервер OAuth2/OIDC (коды, токены, PKCE, revoke); **goth** — upstream-клиент для Google/Telegram/Apple в слое входа SSO. goth сам по себе не может быть единой точкой входа, потому что не выдаёт токены проектам.

## Что выяснено (факты)

### goth vs fosite

- **goth** (`github.com/markbates/goth`) — клиент: `BeginAuthHandler` / `CompleteUserAuth`, набор провайдеров, сессия в cookie. Не выдаёт токены проектам, не хранит клиентов, согласия, refresh/revoke, не отдаёт discovery/JWKS.
- **fosite** (`github.com/ory/fosite`) — сервер: authorization code, PKCE, refresh, introspection, revocation, OIDC ID token; storage-интерфейсы (клиенты, коды, токены, PKCE, сессии) реализуются нами. Это основа Ory Hydra. Даёт контроль и стандартные клиенты, но требует своей БД, ключей и handlers.
- Итог: SSO строится на fosite; goth используется только внутри SSO для входа через Google/Telegram/Apple. Проекты видят только OIDC SSO и не знают, каким провайдером вошёл человек.

### Текущая аутентификация OMR

- `accountFromRequest` (`go/internal/api/sso.go`) принимает четыре независимых механизма: `omr_account`, `sid` (HMAC `DIEZA_SID_SECRET`), `dn_sso` (HMAC `OMR_SSO_SECRET`), `Authorization: Bearer`.
- `handleAuthLogin` уводит на `https://dieza.net/login`, `handleAuthApp` читает `sid`, `handleAuthTelegram` проверяет Telegram Login Widget, `handleAuthApple` проверяет Apple JWT по JWKS.
- `newToken` выдаёт Bearer на 1 год, `cookieValue` — cookie на 180 дней; отзыва токенов нет, `api_token` только читается.
- `dn_sso` несёт флаг `admin`, который перезаписывает `account.is_admin`; общий секрет знают внешний вход и OMR.
- Потребители маршрутов: `app/static/index.html`, `app/static/account.js`, `app/static/login.html`, iOS `apple/ScoreOMR/Account.swift` и `API.swift`, тесты `go/internal/api/*_test.go`.

## Key changes


### 2. Сервис SSO (проект модуль `sso/`)

Новый отдельный Go-модуль в этом репозитории (можно вынести в свой репозиторий без изменения кода):
- `sso/go.mod`, `sso/cmd/sso/main.go` — конфиг, graceful shutdown, subcommands `serve`, `client add|list`, `key rotate`.
- `sso/internal/config/config.go` — issuer, БД, ключи, Google/Telegram/Apple credentials, SMTP, TTL, listen; секреты только из env.
- `sso/internal/httpapi/router.go` — chi-роутер, request-id, логирование, rate limit, security headers.
- `sso/internal/oidc/provider.go` — `fosite` + `compose.Compose`, стратегии RS256, PKCE, OIDC explicit/refresh.
- `sso/internal/oidc/keys.go` — RSA-ключ, `kid`, JWKS, ротация с перекрытием.
- `sso/internal/oidc/handlers.go` — `/.well-known/openid-configuration`, `/oauth2/auth`, `/oauth2/token`, `/oauth2/keys`, `/userinfo`, `/oauth2/revoke`, `/oauth2/introspect`, `/logout` (RP-initiated).
- `sso/internal/oidc/authorize.go` — если сессии SSO нет, `/oauth2/auth` уводит на `/login?return_to=...`; после входа возвращает на исходный authorize-запрос.
- `sso/internal/login/goth.go` — goth-провайдеры Google, Telegram, Apple; state-cookie; callback создаёт/находит `sso_user` и `sso_identity`.
- `sso/internal/login/email.go` — вход по Mail: одноразовая ссылка/код, хеш токена, срок 15 минут, одноразовое использование, `email_verified=true`.
- `sso/internal/login/handlers.go`, `sso/internal/login/pages.go` — `/login`, `/login/google`, `/login/google/callback`, `/login/telegram`, `/login/telegram/callback`, `/login/email`, `/login/email/send`, `/login/email/verify`; страница с кнопками Google, Telegram, Mail (и Apple для iOS).
- `sso/internal/mail/smtp.go` — отправка письма через локальный postfix или настроенный SMTP; шаблон письма; ошибки не раскрывают существование адреса.
- `sso/internal/oidc/session.go` — cookie сессии SSO на `.sso.dieza.net` / `sso.dieza.net`, CSRF для форм, consent для first-party клиентов.
- `sso/internal/store/postgres.go`, `sso/internal/store/queries/*.sql` — реализация интерфейсов fosite: `ClientManager`, `AuthorizeCodeStorage`, `AccessTokenStorage`, `RefreshTokenStorage`, `PKCEStorage`, `OpenIDConnectRequestStorage`; таблицы `sso_user`, `sso_identity`, `sso_login_token`, `sso_client`, `sso_auth_code`, `sso_access_token`, `sso_refresh_token`, `sso_pkce`, `sso_session`, `sso_consent`, `sso_audit`.
- `sso/schema.hcl`, `sso/schema.sql` — схема БД SSO в том же декларативном режиме.
- `sso/data/001_import_legacy_identities.sql` — одноразовый импорт идентичностей из WordPress `tFI_users` (id, email, telegram id) в `sso_identity`; `sso_user.legacy_wp_id` сохраняет старый id, пароли не импортируются.
- `sso/internal/oidc/*_test.go`, `sso/internal/login/*_test.go`, `sso/internal/store/*_test.go` — полный code+PKCE flow на httptest, вход через фейковые Google/Telegram, Mail-токен, неверные `state/nonce/aud/iss/redirect_uri`, просроченный и отозванный токен, ротация refresh.
- `sso/deploy/sso.service`, `sso/deploy/nginx-sso.conf` — systemd и vhost `sso.dieza.net`.

Клиенты и scopes:
- `omr-web` — confidential, redirect `https://omr.dieza.net/auth/callback`;
- `omr-ios` — public, PKCE, redirect `scoreomr://auth/callback`;
- `games`, `store`, `tabs`, `notes` — по одному клиенту, точный allowlist redirect URI;
- scopes: `openid profile email offline_access`, роль — отдельный claim `roles` (админ OMR больше не берётся из cookie).

Безопасность:
- authorization code 5 минут, access 15 минут, refresh 30 дней с ротацией, ID token 15 минут;
- PKCE обязателен для public-клиентов, consent для first-party автоматический, для сторонних — явный;
- секреты клиентов хранятся хешем, ключи — файл 0600 + бэкап, JWKS с двумя `kid` на время ротации;
- связывание аккаунтов только по подтверждённой почте (`email_verified`);
- rate limit на `/login/email/send` и `/oauth2/token`, ответы без перечисления аккаунтов;
- Apple остаётся провайдером SSO для iOS: App Store требует Sign in with Apple, если в приложении есть вход через Google; убрать Apple можно только вместе с изменением iOS-приложения.

Размещение: отдельная БД `dieza_sso` на том же PostgreSQL :5433, сервис `sso`, nginx-вхост `sso.dieza.net`. Чужие сервисы на общем сервере не трогаются.

### 3. OMR как OIDC-клиент

Новые файлы:
- `go/internal/auth/oidc.go` — discovery, verifier ID token по JWKS, генерация/проверка `state`, `nonce`, PKCE, обмен code на token.
- `go/internal/auth/oidc_test.go` — фейковый IdP на httptest.

Изменяемые файлы:
- `go/internal/config/config.go`, `go/internal/config/config_test.go`: `SSOIssuer`, `SSOClientID`, `SSOClientSecret`, `SSORedirectURL`, `SSOScopes`, `OMR_SSO_MODE=legacy|oidc`, `OMR_LEGACY_SSO`.
- `go/internal/api/auth_handlers.go`: `handleAuthLogin` начинает OIDC (state/nonce/PKCE в защищённой cookie); новый `handleAuthCallback` проверяет ID token, берёт `sub/email/email_verified/name`, находит или создаёт аккаунт, ставит `omr_account`; `handleAuthLogout` вызывает `end_session_endpoint` SSO и чистит локальную cookie; `handleAuthApple`/`handleAuthTelegram` остаются только при `OMR_LEGACY_SSO=1`.
- `go/internal/api/auth.go`: `withAuthPage` ведёт на `/auth/login`; `verifySession` и `computeSessionSig` удаляются или остаются только для локальной cookie.
- `go/internal/api/sso.go`: `accountFromRequest` читает только `omr_account` и Bearer; разбор `sid`/`dn_sso` переносится в `go/internal/api/legacy_sso.go` под флагом.
- `go/internal/api/login.go`: страница входа — одна кнопка «Войти через DIEZA.NET»; провайдеры Google/Telegram/Mail/Apple выбираются на странице SSO.
- `go/internal/api/server.go`: маршрут `GET /auth/callback`; остальные `/auth/*` сохраняются для совместимости.
- `go/internal/service/account.go`: `AccountByOIDC` — поиск по `('sso', sub)`, привязка только по `email_verified`, отказ `pending_email`; обновление `last_login/email` идентичности.
- `go/internal/db/queries/mappers/account.xml`: statement `update_identity` (email, email_verified, last_login); схема не меняется.
- `go/internal/api/identity_test.go`, `apple_test.go`, `server_test.go`, `smoke_test.go`: сценарии перевода на OIDC и проверки отказа при неверном `state/nonce/aud`.
- `apple/ScoreOMR/Account.swift`, `apple/ScoreOMR/API.swift`: `ASWebAuthenticationSession` на `/auth/login?app=1` с PKCE, возврат `scoreomr://auth/callback?code=...`, обмен кода на короткоживущий токен OMR; годовой HMAC-токен из `newToken` убирается.
- `app/static/login.html`, `app/static/index.html`: ссылки входа/выхода остаются прежними, старые кнопки Telegram/Apple удаляются.
- `.env.example`, `config.yaml`: блок `SSO_*`; из OMR убираются `OMR_SSO_SECRET`, `DIEZA_SID_SECRET`, `TELEGRAM_BOT_TOKEN` после переходного периода.

Совместимость: `OMR_SSO_MODE=legacy` по умолчанию на время раскатки; после проверки на проде — `oidc`, затем удаление legacy-кода и секретов. Локальная сессия остаётся 180 дней, сессия SSO — 30 дней; при выключенном SSO уже выданные локальные сессии продолжают работать.

### 4. Данные и совместимость аккаунтов

- Новый канал `data/` в OMR: `data/001_link_sso_identities.sql` — сопоставить существующие OMR-аккаунты с `('sso', <sub>)` по `legacy_wp_id`, telegram id и подтверждённой почте; слить дубли через транзакционный `MergeAccounts` (проекты, запуски, права, `account_identity`); без удаления пользовательских данных без слова владельца.
- `schema.hcl` OMR получает `data_migration`; сама таблица создаётся первым `schema apply`.
- В SSO `sub` — новый стабильный UUID (`sso_user.id`); `legacy_wp_id` хранит старый id для одноразового сопоставления. OMR больше не использует `dieza_uid` как ключ входа; после перехода поле остаётся историческим.

### 5. Документация и процесс

- `AGENTS.md`: правила проекта
- `docs/DATABASE.md`: раздел для базы
- `docs/CICD.md`: шаги выкладки 
- `docs/ARCHITECTURE.md` архитектура проекта


## Test plan

# SSO: сборка, vet, тесты
cd sso && go build ./... && go vet ./... && go test ./...

# Полный локальный гейт
OMR_TEST_DATABASE_URL='postgres://.../dieza_omr_test?sslmode=disable' make check

## Assumptions

- На сервере можно создать пустые `dieza_omr_dev` и `dieza_sso_dev` на :5433 (Atlas пишет туда только при нормализации).
- SSO сам хранит Google/Telegram/Apple credentials и отправляет письма через локальный postfix или настроенный SMTP; внешний сервис входа не участвует.
- Вход по Mail — одноразовая ссылка (passwordless) с `email_verified=true`; если владелец захочет пароль, добавляется argon2-хранилище позже.
- `sub` в SSO — новый UUID; `legacy_wp_id` хранит старый id из `tFI_users` для одноразового сопоставления.
- Apple остаётся в SSO для iOS из-за требования App Store; убрать его можно только вместе с изменением iOS-приложения.
- Полный декларативный режим принят с рисками: реестр `atlas_schema_revisions` замораживается, `migrate apply` на проде больше не используется, data-миграции идут отдельным каналом, expand/contract остаётся обязательным, потому что откат возвращает только код.
- SSO живёт отдельным модулем `sso/` в этом репозитории и деплоится отдельным сервисом; вынос в отдельный репозиторий не меняет код.

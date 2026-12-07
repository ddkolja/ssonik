# Архитектура SSO DIEZA.NET

**Статус:** описывает фактическое состояние после выкладки `2f96b5d` (bigint identity, стабильный `subject`).
**Источник истины схемы:** `sso/schema.hcl`. ER-диаграмма — §7.6.

---

## 1. Назначение и границы

SSO DIEZA.NET — единая точка входа для продуктов экосистемы (OMR, игры, магазин, заметки).
Он аутентифицирует пользователя любым из провайдеров (Telegram, почта, Google, Apple),
поддерживает единый аккаунт и выдаёт токены по OAuth 2.0 / OpenID Connect.

В границы входят:

- OIDC-провайдер (`https://sso.dieza.net`): discovery, JWKS, authorize, token, userinfo, revoke, introspect, logout;
- страницы входа и привязки почты;
- управление клиентами (client_id, redirect URI, scopes, секреты);
- хранение пользователей, идентичностей, сессий и протокольных данных.

Вне границ: бизнес-логика продуктов, их сессии и права (продукт получает `sub`, `email`, `roles` и сам решает доступ).

---

## 2. Компоненты

| Компонент | Путь | Ответственность |
|---|---|---|
| `cmd/sso` | `sso/cmd/sso` | загрузка конфигурации, ключей, пула PostgreSQL, запуск HTTP-сервера, graceful shutdown |
| `internal/config` | `sso/internal/config` | конфигурация только из env; проверки (https issuer, секрет ≥32) |
| `internal/httpapi` | `sso/internal/httpapi` | маршруты, middleware (request id, real IP, recover, логи, security headers, body limit, rate limit) |
| `internal/oidc` | `sso/internal/oidc` | fosite: authorize, token, userinfo, revoke, introspect, logout, discovery, JWKS, ключи подписи |
| `internal/login` | `sso/internal/login` | вход: Telegram Login Widget, одноразовая ссылка по почте, goth (Google/Apple), страницы, CSRF, привязка почты |
| `internal/mail` | `sso/internal/mail` | отправка писем через SMTP |
| `internal/store` | `sso/internal/store` | PostgreSQL: fosite storage + пользователи, идентичности, сессии, клиенты, аудит |

```mermaid
flowchart LR
  B[Браузер / приложение] -->|/oauth2/auth| AZ[oidc.Authorize]
  AZ -->|нет сессии| LG[login handlers]
  LG -->|почта| MA[(SMTP)]
  LG -->|Telegram| TG[Telegram]
  LG -->|Google / Apple| GO[goth]
  AZ -->|code + state| B
  B -->|/oauth2/token| TK[oidc.Token]
  TK --> ST[(PostgreSQL)]
  B -->|/userinfo| UI[oidc.UserInfo]
  UI --> ST
```

---

## 3. Вход пользователя

### 3.1. Почта (magic link)

1. `POST /login/email/send` (rate limit 10/мин, CSRF) — создаётся `sso_login_token` (15 минут, одноразовый), письмо со ссылкой `/login/email/verify?token=…`.
2. Ссылка открывает страницу подтверждения (токен не гасится — почтовые сканеры), затем `POST /login/email/verify` (CSRF).
3. Токен гасится (`used_at`), пользователь находится по identity `email` или создаётся; выдаётся сессия.

### 3.2. Telegram

`GET /login/telegram` принимает подписанные поля Login Widget; проверяются HMAC (`bot token`), `auth_date` (свежесть), формируется identity `telegram:<id>`.

### 3.3. Google / Apple

`goth` OAuth: `google` (проверка `verified_email`), `apple` (в т.ч. `@privaterelay.appleid.com` считается подтверждённым). Кнопки показываются только при заданных кредах.

### 3.4. Правило обязательной почты

Аккаунт, созданный без подтверждённой почты (Telegram, неподтверждённый Google, Apple relay), получает `email_required=true`:

- `/oauth2/auth` не выдаёт код: редирект на `/login/email/required?return_to=…`;
- страница отправляет ссылку подтверждения, привязанную к `user_id` (`sso_login_token.user_id`);
- после подтверждения `email_verified=true`, `email_required=false`, создаётся identity `email`;
- чужая почта не перехватывается (`ErrEmailTaken`), склейка аккаунтов — только по подтверждённой почте.

Старые аккаунты (`email_required=false`) правило не затрагивает.

---

## 4. OAuth 2.0 / OpenID Connect

### 4.1. Эндпоинты

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/.well-known/openid-configuration` | discovery |
| GET | `/oauth2/keys` | JWKS |
| GET | `/oauth2/auth` | authorization code flow |
| POST | `/oauth2/token` | обмен кода, refresh (rate limit 10/мин) |
| GET/POST | `/userinfo` | claims по access token |
| POST | `/oauth2/revoke` | отзыв токена |
| POST | `/oauth2/introspect` | интроспекция |
| GET | `/logout` | выход, удаление сессии |
| GET | `/healthz` | liveness |

### 4.2. Клиенты

| client_id | Тип | Redirect | Назначение |
|---|---|---|---|
| `omr-web` | confidential | `https://omr.dieza.net/auth/callback` | веб OMR, секрет sha256 |
| `omr-ios` | public + PKCE | `scoreomr://auth/callback` | iOS OMR |

Секреты confidential-клиентов хранятся как sha256; в открытом виде показываются один раз при создании.

### 4.3. Токены и scopes

- scopes: `openid profile email offline_access`;
- grant types: `authorization_code`, `refresh_token`;
- TTL: code 5 мин, access 15 мин, ID token 15 мин, refresh 30 дней (ротация при обновлении), сессия 30 дней;
- `sub` = `sso_user.subject` (стабильный, не PK);
- claims: `sub`, `email`, `email_verified`, `name`, `roles` (пусто до ролевой модели);
- PKCE обязателен для public-клиентов; проверка `redirect_uri` — по allowlist.

### 4.4. Выход

`GET /logout` удаляет сессию SSO и cookie. Клиентские сессии завершаются на стороне клиента (front/back-channel logout не реализован — §10).

---

## 5. Сессии и защита форм

- cookie сессии: HttpOnly, Secure, SameSite=Lax, Path=/; имя — `sso_sid`;
- серверная сессия: `sso_session` (`token_hash` sha256, `expires_at`);
- CSRF: отдельная cookie + скрытое поле `csrf` на каждой форме входа/привязки;
- rate limit: отправка письма 10/мин, подтверждение 30/мин, token endpoint 10/мин (на IP);
- `return_to` допускается только относительный `/oauth2/auth...` (`SafeReturnTo`);
- тело запроса ограничено 1 MiB, security headers, логи без query (в ней `code`/`state`).

---

## 6. Безопасность

| Угроза | Мера |
|---|---|
| Перехват authorization code | PKCE для public, одноразовый код 5 мин |
| Подделка `state`/`nonce` | проверка fosite, хранение `sso_oidc_request` |
| Replay `client_assertion` | `sso_client_assertion.jti` (UNIQUE) |
| Перебор почты/токенов | rate limit, одноразовые токены 15 мин |
| Кража refresh | ротация при обновлении, отзыв по `request_id`/signature |
| CSRF на формах | CSRF-cookie + поле + проверка на POST |
| Открытый redirect | allowlist `sso_client_redirect` |
| Утечка секретов | только env/файлы 0600; секреты клиентов — sha256 |
| Подмена `sub` | `sub` — стабильный `subject`, не PK |

Не реализовано (см. AUDIT): ротация ключей с перекрытием `kid`, алерты на 401/403/5xx, `gitleaks`/`govulncheck` в CI, запись в `sso_audit`, регулярная проверка восстановления бэкапов.

---

## 7. База данных

### 7.1. Принципы

- 14 таблиц; у каждой `id BIGINT GENERATED ALWAYS AS IDENTITY` — единственный PK;
- натуральные ключи — UNIQUE, используются для протокольных поисков и `ON CONFLICT`;
- все связи — FK; поведение удаления задано;
- структура — только в `sso/schema.hcl`; SQL (`schema.sql`) генерируется из HCL и служит для тестов/dev;
- пагинация/сортировка — по `id`.

### 7.2. Назначение таблиц

| Таблица | Назначение |
|---|---|
| `sso_user` | учётная запись: `subject` (публичный id), `email`, `email_verified`, `email_required`, `name`, `legacy_wp_id`, soft delete |
| `sso_identity` | связь провайдер+subject → пользователь; UNIQUE `(provider,subject)`, `(user_id,provider)` |
| `sso_session` | сессии SSO: `token_hash`, `csrf`, `expires_at` |
| `sso_login_token` | одноразовые ссылки: почта + опционально `user_id` (привязка) |
| `sso_client` | OIDC-клиенты: `client_id` (UNIQUE), секрет (sha256), grant/response types, scopes |
| `sso_client_redirect` | allowlist redirect URI: UNIQUE `(client_id,uri)` |
| `sso_client_assertion` | защита от повтора `jti` |
| `sso_consent` | согласия: UNIQUE `(user_id,client_id)` |
| `sso_auth_code` | authorization code (fosite) |
| `sso_access_token` | access token (fosite) |
| `sso_refresh_token` | refresh token (fosite) |
| `sso_pkce` | PKCE-сессия (fosite) |
| `sso_oidc_request` | OIDC-запрос (fosite) |
| `sso_audit` | журнал событий: `event`, `actor_id`, `client_id`, `details` |

### 7.3. Связи и удаление

| Связь | ON DELETE |
|---|---|
| `sso_identity.user_id` → `sso_user.id` | CASCADE |
| `sso_session.user_id` → `sso_user.id` | CASCADE |
| `sso_login_token.user_id` → `sso_user.id` | CASCADE (nullable) |
| `sso_consent.user_id` → `sso_user.id` | CASCADE |
| `sso_consent.client_id` → `sso_client.client_id` | CASCADE |
| `sso_client_redirect.client_id` → `sso_client.client_id` | CASCADE |
| токены (`auth_code`, `access`, `refresh`, `pkce`, `oidc_request`).`client_id` → `sso_client.client_id` | CASCADE |
| `sso_audit.actor_id` → `sso_user.id` | SET NULL |
| `sso_audit.client_id` → `sso_client.client_id` | SET NULL |

Все FK-колонки проиндексированы (кроме покрытых UNIQUE/PK с этой колонкой в начале).

### 7.4. Публичный идентификатор

`sso_user.subject` — стабильный `sub` в токенах. Он не меняется при смене типа PK и переездах БД. У пользователей, созданных до перехода на bigint, сохранён прежний UUID; новым выдаётся 32 hex-символа. Клиенты (OMR и др.) хранят именно `sub`.

### 7.5. Индексы

- UNIQUE: `email`, `subject`, `legacy_wp_id`, `(provider,subject)`, `(user_id,provider)`, `token_hash` (сессии и login-токены), `client_id`, `(client_id,uri)`, `(user_id,client_id)`, `jti`, `signature`, `authorize_code`;
- FK: `user_id` (session, login_token, audit.actor), `client_id` (consent, audit, tokens);
- служебные: `request_id` (access/refresh — отзыв по запросу), `created_at` (аудит).

### 7.6. ER-диаграмма

```mermaid
erDiagram
  SSO_USER {
    bigint id PK
    text subject UK
    bigint legacy_wp_id UK
    text email UK
    bool email_verified
    bool email_required
    text name
    timestamptz created_at
    timestamptz updated_at
    timestamptz deleted_at
  }
  SSO_IDENTITY {
    bigint id PK
    bigint user_id FK
    text provider
    text subject
    text email
    bool email_verified
    timestamptz created_at
    timestamptz last_login
  }
  SSO_SESSION {
    bigint id PK
    bytea token_hash UK
    bigint user_id FK
    text csrf
    timestamptz created_at
    timestamptz expires_at
  }
  SSO_LOGIN_TOKEN {
    bigint id PK
    bytea token_hash UK
    text email
    bigint user_id FK
    timestamptz expires_at
    timestamptz used_at
    timestamptz created_at
  }
  SSO_CLIENT {
    bigint id PK
    text client_id UK
    text name
    bytea hashed_secret
    bool public
    text grant_types
    text response_types
    text scopes
    text audience
    timestamptz created_at
  }
  SSO_CLIENT_REDIRECT {
    bigint id PK
    text client_id FK
    text uri
  }
  SSO_CLIENT_ASSERTION {
    bigint id PK
    text jti UK
    timestamptz exp
  }
  SSO_CONSENT {
    bigint id PK
    bigint user_id FK
    text client_id FK
    text scopes
    timestamptz created_at
  }
  SSO_AUTH_CODE {
    bigint id PK
    text signature UK
    text request_id
    text client_id FK
    text subject
    text_arr requested_scope
    text_arr granted_scope
    text_arr audience
    jsonb form
    jsonb session
    timestamptz expires_at
    bool invalidated
    timestamptz created_at
  }
  SSO_ACCESS_TOKEN {
    bigint id PK
    text signature UK
    text request_id
    text client_id FK
    text subject
    text_arr requested_scope
    text_arr granted_scope
    text_arr audience
    jsonb form
    jsonb session
    timestamptz expires_at
    bool invalidated
    timestamptz created_at
  }
  SSO_REFRESH_TOKEN {
    bigint id PK
    text signature UK
    text request_id
    text client_id FK
    text subject
    text_arr requested_scope
    text_arr granted_scope
    text_arr audience
    jsonb form
    jsonb session
    timestamptz expires_at
    bool invalidated
    timestamptz created_at
  }
  SSO_PKCE {
    bigint id PK
    text signature UK
    text request_id
    text client_id FK
    text subject
    text_arr requested_scope
    text_arr granted_scope
    text_arr audience
    jsonb form
    jsonb session
    timestamptz expires_at
    bool invalidated
    timestamptz created_at
  }
  SSO_OIDC_REQUEST {
    bigint id PK
    text authorize_code UK
    text request_id
    text client_id FK
    text subject
    text_arr requested_scope
    text_arr granted_scope
    text_arr audience
    jsonb form
    jsonb session
    timestamptz expires_at
    bool invalidated
    timestamptz created_at
  }
  SSO_AUDIT {
    bigint id PK
    timestamptz created_at
    text event
    bigint actor_id FK
    text client_id FK
    text ip
    text user_agent
    jsonb details
  }

  SSO_USER ||--o{ SSO_IDENTITY : "идентичности"
  SSO_USER ||--o{ SSO_SESSION : "сессии"
  SSO_USER |o--o{ SSO_LOGIN_TOKEN : "привязка почты"
  SSO_USER ||--o{ SSO_CONSENT : "согласия"
  SSO_USER |o--o{ SSO_AUDIT : "действия"
  SSO_CLIENT ||--o{ SSO_CLIENT_REDIRECT : "redirect URI"
  SSO_CLIENT ||--o{ SSO_CONSENT : "согласия"
  SSO_CLIENT ||--o{ SSO_AUTH_CODE : "коды"
  SSO_CLIENT ||--o{ SSO_ACCESS_TOKEN : "access"
  SSO_CLIENT ||--o{ SSO_REFRESH_TOKEN : "refresh"
  SSO_CLIENT ||--o{ SSO_PKCE : "PKCE"
  SSO_CLIENT ||--o{ SSO_OIDC_REQUEST : "OIDC-запросы"
  SSO_CLIENT |o--o{ SSO_AUDIT : "действия"
```

Пояснения к диаграмме:

- `text_arr` — PostgreSQL `text[]` (Mermaid не поддерживает `[]` в типе);
- составные UNIQUE (`(provider,subject)`, `(user_id,provider)`, `(client_id,uri)`, `(user_id,client_id)`) показаны в §7.5, на диаграмме — по одной колонке;
- `SSO_CLIENT_ASSERTION` не имеет FK (jti не привязан к клиенту);
- nullable-FK (`login_token.user_id`, `audit.actor_id`, `audit.client_id`) отмечены `|o--o{`.

---

## 8. Деплой и эксплуатация

1. Push в `main` → GitHub Actions: `lint + test` (PostgreSQL 19, схема из `schema.sql`) → сборка `linux/amd64` → выкладка.
2. Выкладка (`deploy/ci/ci-deploy.sh`): приём пакета → дамп БД → `atlas schema diff` → гейт `schema-lint.sh` (блокирует DROP/RENAME/SET NOT NULL/DELETE) → `atlas apply` → установка бинарника → health-check 90 с → автооткат при неудаче.
3. Приватный ключ деплоя — forced command (`status`, `deploy <sha>`, `rollback`), sudo только на `ci-deploy.sh`.
4. Продакшн: `/opt/dieza-sso/{sso,sso.prev,.env,schema.hcl,deployed.log,rollback.state}`, systemd `dieza-sso`, БД `dieza_sso` (PostgreSQL 19, порт 5433).
5. Бэкапы: ежедневный `pg_dump` (14 дней), ключи подписи — 7 копий.
6. Atlas: стандартная сборка v1.4.0; dev-БД `dieza_sso_dev` всегда пустая (иначе `schema apply` отказывается).

---

## 9. Соответствие OAuth 2.0 / OIDC

| Требование | Состояние |
|---|---|
| Discovery + JWKS | есть |
| Authorization Code Flow | есть |
| PKCE (S256) | есть, обязателен для public |
| Refresh token + ротация | есть |
| UserInfo | есть |
| Revoke / Introspect | есть |
| Logout (RP-initiated) | частично: сессия SSO; back/front-channel нет |
| `state` / `nonce` | проверяются |
| `sub` стабилен | да (`sso_user.subject`) |
| Scopes `openid profile email offline_access` | есть |
| Client authentication: basic/post/none | есть |

---

## 10. Ограничения и открытые вопросы

1. Нет back/front-channel logout и управления сессиями на стороне клиентов.
2. Один ключ подписи; ротация с перекрытием `kid` не реализована.
3. `sso_audit` не заполняется кодом; `roles` пусты до появления ролевой модели.
4. Нет джоба очистки истёкших сессий/кодов/токенов и `jti`.
5. Нет алертов на всплеск 401/403/5xx; нет `gitleaks`/`govulncheck` в CI.
6. iOS OMR: вход через SSO не завершён (`ASWebAuthenticationSession` + PKCE — этап S4).
7. Legacy-маршруты OMR (`OMR_LEGACY_SSO`) не выключены.
8. Google/Apple: креды не заведены; кнопки скрыты.

Полный перечень с критериями — `docs/AUDIT.md`; последовательность работ — `docs/implementation-plan.md`.

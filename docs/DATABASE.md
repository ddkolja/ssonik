# База данных SSO DIEZA.NET

**Источник истины схемы:** `sso/schema.hcl`. Правила проектирования и изменения схемы — `AGENTS.md`.
**Прод:** PostgreSQL 19, `127.0.0.1:5433`, база `dieza_sso`; роль приложения без DDL. Тесты и dev — `sso/internal/store/schema.sql`.

## 1. Принципы

- 14 таблиц; у каждой `id BIGINT GENERATED ALWAYS AS IDENTITY` — единственный PK;
- натуральные ключи — UNIQUE, используются для протокольных поисков и `ON CONFLICT`;
- все связи — FK; поведение удаления задано;
- структура — только в `sso/schema.hcl`; SQL (`schema.sql`) генерируется из HCL и служит для тестов/dev;
- пагинация/сортировка — по `id`.

## 2. Назначение таблиц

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

## 3. Связи и удаление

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

## 4. Публичный идентификатор

`sso_user.subject` — стабильный `sub` в токенах. Он не меняется при смене типа PK и переездах БД. У пользователей, созданных до перехода на bigint, сохранён прежний UUID; новым выдаётся 32 hex-символа. Клиенты (OMR и др.) хранят именно `sub`.

## 5. Индексы

- UNIQUE: `email`, `subject`, `legacy_wp_id`, `(provider,subject)`, `(user_id,provider)`, `token_hash` (сессии и login-токены), `client_id`, `(client_id,uri)`, `(user_id,client_id)`, `jti`, `signature`, `authorize_code`;
- FK: `user_id` (session, login_token, audit.actor), `client_id` (consent, audit, tokens);
- служебные: `request_id` (access/refresh — отзыв по запросу), `created_at` (аудит).

## 6. ER-диаграмма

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
- составные UNIQUE (`(provider,subject)`, `(user_id,provider)`, `(client_id,uri)`, `(user_id,client_id)`) показаны в §5, на диаграмме — по одной колонке;
- `SSO_CLIENT_ASSERTION` не имеет FK (jti не привязан к клиенту);
- nullable-FK (`login_token.user_id`, `audit.actor_id`, `audit.client_id`) отмечены `|o--o{`.

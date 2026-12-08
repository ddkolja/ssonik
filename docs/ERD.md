# ER-диаграмма

Источник — `sso/schema.hcl`; описание таблиц и индексов — `docs/DATABASE.md`.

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
- составные UNIQUE (`(provider,subject)`, `(user_id,provider)`, `(client_id,uri)`, `(user_id,client_id)`) показаны в `docs/DATABASE.md` (§3), на диаграмме — по одной колонке;
- `SSO_CLIENT_ASSERTION` не имеет FK (jti не привязан к клиенту);
- nullable-FK (`login_token.user_id`, `audit.actor_id`, `audit.client_id`) отмечены `|o--o{`.

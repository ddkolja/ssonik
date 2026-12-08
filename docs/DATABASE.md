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

Диаграмма — `docs/ERD.md` (Mermaid `erDiagram`: таблицы, колонки, PK/FK/UNIQUE, кардинальность, nullable-FK).

# ssonik — единый вход DIEZA.NET (OIDC)

Отдельный сервис `sso.dieza.net` на Go (chi + fosite + pgx), база `dieza_sso` на PostgreSQL 19 (:5433).
Служит единственной точкой входа для dieza.net и приложений (OMR web, позже iOS и другие сайты).
Вход: Telegram Login Widget, почта (magic-link), Google и Apple (если заданы креды).

## Раскладка

```
sso/cmd/sso            serve | client add|list | key rotate | version
sso/internal/{oidc,store,login,mail,httpapi,config}
sso/schema.hcl         декларативная схема — источник истины (Atlas)
sso/internal/store/schema.sql  схема для тестов (генерируется из HCL)
sso/deploy/            systemd, nginx, ручной deploy.sh, ci/ — автодеплой
.github/workflows/     ci-cd.yml (тесты → сборка → выкладка), rollback.yml
AGENTS.md              правила проекта (обязательны)
docs/                  ARCHITECTURE, DATABASE, ERD, AUDIT — фактическое состояние
```

## Конфигурация

`/opt/dieza-sso/.env` (root, 0600) — образец в `sso/.env.example`. Обязательные:
`SSO_DATABASE_URL`, `SSO_GLOBAL_SECRET` (≥32), `SSO_ISSUER`, `SSO_PUBLIC_URL`, `SSO_LISTEN`,
`SSO_KEY_DIR`. Провайдеры подключаются наличием переменных: `SSO_TELEGRAM_*`, `SSO_GOOGLE_*`,
`SSO_APPLE_*`. Почта — `SSO_SMTP_*` / `SSO_MAIL_FROM`.

## Тесты

```sh
cd sso
export SSO_TEST_DATABASE_URL='postgres://…/dieza_sso_test?sslmode=disable'   # пустая БД + schema.sql
go test -p 1 -count=1 ./...   # пакеты делят одну БД: параллельно нельзя
```

Без `SSO_TEST_DATABASE_URL` пакет `store` печатает `ok`, но тесты пропускаются.

## Деплой

Push в `main` → GitHub Actions: тесты → сборка linux/amd64 → выкладка на sniper
(`sso-deploy`, forced-command, sudo только на `ci-deploy.sh`) → дамп БД → Atlas
(`schema diff → schema-lint → schema apply`) → установка бинарника → health-check,
при неудаче — автоматический откат. Ручной откат — workflow `rollback`.

Схема применяется из `schema.hcl`; разрушающие изменения блокируются, пока нет
`/opt/dieza-sso/deploy/atlas/ALLOW_DESTRUCTIVE` (первая строка — причина).
Dev-БД Atlas `dieza_sso_dev` обязана оставаться пустой.

Аварийный ручной путь: `sso/deploy/deploy.sh` (scp + restart, схему не применяет).

## Данные

- Новый пользователь, созданный без подтверждённой почты (Telegram, unverified Google, Apple relay),
  получает `email_required=true`: authorize не выдаёт токены, пока почта не привязана на
  `/login/email/required` (ссылка подтверждения несёт `user_id`, чужая почта не перехватывается).
  Старые аккаунты (`email_required=false`) не затронуты.
- Аккаунты OMR привязаны к SSO через `account_identity('sso', <sso_user.subject>)` — это же значение уходит в claim `sub`:
  telegram-аккаунты — по совпадению telegram-id, WP-аккаунты — по `legacy_wp_id`.
- Импорт WP-пользователей в SSO выполнен частично: только те, кто нужен OMR; массовый импорт
  ждёт решения по дублям почт в WordPress.
- Перед изменениями данных — `pg_dump` обеих БД; ежедневные бэкапы: `/usr/local/bin/dieza-backup.sh`
  (cron, дампы 14 дней + ключи подписи 7 копий).

# Деплой и эксплуатация

Процесс выкладки и параметры продакшн-контура.

1. Push в `main` → GitHub Actions: `lint + test` (PostgreSQL 19, схема из `schema.sql`) → сборка `linux/amd64` → выкладка.
2. Выкладка (`deploy/ci/ci-deploy.sh`): приём пакета → дамп БД → `atlas schema diff` → гейт `schema-lint.sh` (блокирует DROP/RENAME/SET NOT NULL/DELETE) → `atlas apply` → установка бинарника → health-check 90 с → автооткат при неудаче.
3. Приватный ключ деплоя — forced command (`status`, `deploy <sha>`, `rollback`), sudo только на `ci-deploy.sh`.
4. Продакшн: `/opt/dieza-sso/{sso,sso.prev,.env,schema.hcl,deployed.log,rollback.state}`, systemd `dieza-sso`, БД `dieza_sso` (PostgreSQL 19, порт 5433).
5. Бэкапы: ежедневный `pg_dump` (14 дней), ключи подписи — 7 копий.
6. Atlas: стандартная сборка v1.4.0; dev-БД `dieza_sso_dev` всегда пустая (иначе `schema apply` отказывается).

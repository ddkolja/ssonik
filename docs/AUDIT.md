# Аудит SSO DIEZA.NET

**Дата:** 08.12.2026
**Объект:** репозиторий `/Users/nikolai/Coding/ssonik` (`main`, `8522f02`) и прод `https://sso.dieza.net` (`2f96b5de2df7368042fa0c38e8b051f9752185e8`).
**Характер работы:** только аудит. Код, схема и прод не изменялись; временный PoC-тест удалён, рабочее дерево чистое.

---

## 1. Резюме

Сервис в рабочем состоянии: прод здоров, схема синхронизирована с HCL, тесты на чистой БД и с `-race` проходят, деплой-пайплайн защищён forced-command и автоматическим откатом, базовая гигиена аутентификации (PKCE для public-клиентов, ротация refresh, allowlist redirect, CSRF, HttpOnly/Secure/SameSite, HSTS) выполнена.

Критических уязвимостей, дающих удалённый захват существующего аккаунта без действий пользователя, не найдено. Найдено **3 высоких**, **13 средних** и **12 низких** проблем. Главные:

1. **Account pre-hijacking через привязку почты** (подтверждён PoC): ссылка привязки принимается в любом браузере и сразу логинит его в аккаунт инициатора. Атакующий может «присвоить» будущие входы жертвы через Google/почту.
2. **17 достижимых (по графу вызовов) уязвимостей в зависимостях** (govulncheck), включая go-jose DoS/panic на пути разбора JWT и SQL-инъекцию в pgx. Подтверждённой эксплуатации в текущих запросах нет (см. H-02), но версии необходимо обновить.
3. **Лимит 10 запросов/мин на `/oauth2/token` по IP** ломает server-to-server обмен кодами: OMR ходит на SSO через `127.0.0.1`, все обмены делят один bucket. При росте нагрузки вход начнёт отдавать 429.

Отдельно: **почта на адреса `@dieza.net` не доставляется** (у домена нет MX, A указывает на Cloudflare, postfix не может подключиться к порту 25). В очереди висит письмо с 06.12.2026; это значит, что вход по почте для собственного домена сломан, и никто этого не заметил — мониторинга доставки нет.

Аудит от 07.12.2026 (схема и ключи) закрыт и заменён этим файлом, его текст — в истории git. Незакрытые пункты, не покрытые находками ниже, перенесены в раздел 10.

| Severity | Кол-во | Кратко |
|---|---|---|
| Critical | 0 | — |
| High | 3 | pre-hijacking, уязвимые зависимости, лимит token endpoint |
| Medium | 13 | RealIP-спуфинг, доставка почты, DKIM, аудит, очистка, тесты, бэкапы, мониторинг, 404, logout, сессии, email-троттлинг, CI |
| Low | 12 | PKCE для confidential, мёртвый код, limiter reset, introspect, jti-гонка, hardening, deploy.sh, ключи, CSP, документация и др. |

---

## 2. Что и как проверялось

Читались: весь Go-код (4403 строки), `schema.hcl`, `schema.sql`, `ci-cd.yml`, `rollback.yml`, серверные скрипты деплоя, systemd/nginx-конфиги, README и `docs/ARCHITECTURE.md`; выборочно — прежний аудит и план реализации (удалён 08.12.2026).

Выполнено:

- `go build ./...`, `go vet ./...`, `gofmt -l .` — чисто; `staticcheck` — 3 замечания (RealIP, два неиспользуемых поля в тестах).
- Тесты на **чистой** БД `sso_audit_test` (schema.sql), `-p 1`, затем `-race`: все пакеты зелёные. Покрытие: config 78.9%, httpapi 94.4%, login 74.4%, mail 63.9%, oidc 84.2%, store 76.0%, cmd/sso 0%.
- `govulncheck` (`go1.27.4`, база vuln.go.dev на 08.12.2026).
- Прод (read-only): `curl` healthz/discovery/JWKS/`/`; `ssh sniper` — `rollback.state`, `deployed.log`, `systemctl`, `ss`, `psql`, `journalctl`, `postqueue`, `/var/log/mail.log`, `systemd-analyze security`.
- `atlas schema diff` прод ↔ `schema.hcl` и `schema.sql` ↔ `schema.hcl`; сверка sha256 HCL на сервере и локально.
- Сверка `sso_user.subject` (13) с `dieza_omr.account_identity(provider='sso')` (13) — совпадают.
- Поиск приватных ключей/токенов по всем ревизиям git (шаблоны PEM и Telegram bot token) — совпадений нет.
- Одноразовый PoC account pre-hijacking (тест удалён после прогона).

**Ограничения:** не запускался OIDC conformance suite, нет нагрузочного теста и внешнего пентеста, не проверялись правила Cloudflare/WAF и код OMR (кроме факта вызова token endpoint), не выполнялось восстановление из бэкапа. Полный аудит истории git на все типы секретов не делался — только поиск по характерным шаблонам.

---

## 3. Фактическое состояние прода

| Параметр | Значение |
|---|---|
| Версия | `2f96b5de2df7368042fa0c38e8b051f9752185e8` (`2f96b5d`), `main` ушёл вперёд на два docs-коммита (`3036fc7`, `8522f02`); workflow не запускался — paths-ignore |
| Сервис | `dieza-sso.service` active, `NRestarts=0`, слушает `127.0.0.1:8160` |
| Health | `/healthz` 200, discovery 200, JWKS 200, `kid=4c541c387b2eadee` |
| БД | PostgreSQL 19.0 на `127.0.0.1:5433`, база `dieza_sso`, 9.5 MB |
| Данные | 13 пользователей, 15 идентичностей, 2 клиента (`omr-web`, `omr-ios`), 2 redirect, audit = 0 строк |
| Схема | 14 таблиц, 14 PK, 13 FK, все `id` = `bigint`; прод ↔ HCL: «Schemas are synced»; `schema.sql` ↔ HCL: synced |
| Ключи | один RSA-2048 `oidc-4c541c387b2eadee.pem`, каталог `0700 dieza-sso`, файл `0600`; ротации не было |
| Секреты | `/opt/dieza-sso/.env` `0600 root:root`, `SSO_GLOBAL_SECRET` 64 символа; в git секретов нет |
| Роль БД | `dieza_sso` — не суперпользователь, не владелец таблиц; только SELECT/INSERT/UPDATE/DELETE на 14 таблицах; DDL/TRUNCATE нет |
| Postgres доступ | только `127.0.0.1`/`::1`, `scram-sha-256`, `ssl=on` |
| TLS | LE `*.dieza.net`, срок до 22.01.2027, certbot.timer active; за Cloudflare |
| Бэкапы | cron 03:17, `daily-20261208.dump` 97 994 Б, `keys-20261208.tar.gz`; хранятся на том же сервере |
| Почта | SPF `ip4:137.74.113.227 ~all`, DMARC `p=none`, DKIM нет; исходящий 25 к Gmail/Yandex открыт |
| systemd hardening | `systemd-analyze security` — 8.3 EXPOSED |
| Провайдеры входа | фактически Telegram + почта; Google/Apple в `.env` не настроены |

---

## 4. Высокие находки

### H-01 · Account pre-hijacking через привязку почты

**Где:** `sso/internal/login/handlers.go:213-252` (`emailVerify`), `sso/internal/store/session.go:233-275` (`AttachEmail`), `sso/internal/login/handlers.go:273-320` (`emailRequiredSend`).

**Суть.** Ссылка привязки почты создаётся с `user_id` инициатора (`CreateLoginTokenForUser`), но при переходе по ссылке сервер не проверяет, что текущий браузер принадлежит этому пользователю: `emailVerify` берёт `uid` из токена, вызывает `AttachEmail(uid, email)` и затем `startSession(w, r, uid)`. Достаточно нажать кнопку «Войти» в чужом браузере.

**Сценарий (подтверждён PoC):**

1. Атакующий входит любым провайдером (например, Telegram), получает `email_required=true` и сессию.
2. На `/login/email/required` вводит почту жертвы — письмо уходит жертве, токен привязан к `uid` атакующего.
3. Жертва (своего аккаунта SSO у неё нет) открывает письмо, видит обычную страницу «Подтвердите вход» и нажимает кнопку.
4. Сервер привязывает почту жертвы к аккаунту атакующего и **выдаёт браузеру жертвы сессию аккаунта атакующего**. Дальше жертва сама загружает данные в чужой аккаунт, а вход по этой почте (и склейка Google/Apple по `email_verified`) ведёт в аккаунт атакующего. Атакующий сохраняет доступ через свою Telegram-идентичность.

PoC (временный тест, удалён): атакующий `telegram:9001` → привязка `victim@example.com` → подтверждение без cookie атакующего → `Session(victim)` вернул `uid=41`, то есть аккаунт атакующего. Вывод теста: `ПОДТВЕРЖДЕНО: клик жертвы по ссылке атакующего вошёл в аккаунт uid=41`.

**Влияние.** Захват будущих входов жертвы (pre-hijacking), утечка данных, которые она загрузит, невозможность для неё создать собственный аккаунт с этой почтой без обращения в поддержку.

**Исправление:**
- при `uid != 0` требовать активную сессию и `session.user_id == uid`; иначе 403 и запись события;
- не создавать новую сессию для привязки — использовать текущую; после привязки показывать «почта привязана к аккаунту, созданному через Telegram/…»;
- сократить TTL токена привязки до 10 минут, гасить прежние токены пользователя/адреса;
- отправить уведомление на привязанный адрес после успеха;
- регрессионный тест: POST из «чужого» браузера → 403, из сессии владельца → успех.

**Проверка после фикса:** PoC-сценарий не проходит; в `sso_audit` есть событие отказа.

---

### H-02 · 17 достижимых уязвимостей в зависимостях

**Где:** `sso/go.mod`, транзитивные модули.

**Доказательство.** `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`:

```
Your code is affected by 17 vulnerabilities from 7 modules.
```

Ключевые (с путями вызова):

| OSV | Модуль | Сейчас → fix | Что |
|---|---|---|---|
| GO-2025-3485 | `go-jose/v3` | 3.0.3 → 3.0.5 | DoS при разборе JWT (`ParseSigned`) |
| GO-2026-4945 | `go-jose/v3` | 3.0.3 → 3.0.5 | panic при JWE-разборе |
| GO-2026-5004 | `pgx/v5` | 5.7.2 → 5.9.2 | SQL-инъекция через путаницу плейсхолдеров с dollar-quoted строками |
| GO-2026-4771/4772 | `pgx/v5` | 5.7.2 → 5.9.0 | CVE-2026-33815/33816 |
| GO-2026-4918, 6603, 6611, 6612, 6617 | `x/net` | 0.25.0 → 0.53–0.60 | HTTP/2 DoS/panic, утечки памяти |
| GO-2025-4116 и серия 2026-50xx | `x/crypto` | 0.35.0 → 0.52–0.60 | SSH/agent DoS и обходы ограничений |
| GO-2026-4762, 6061, 6348, 6441, 6443 | `grpc` | 1.59.0 → 1.79–1.83 | RBAC/HTTP2/OOM/panic |
| GO-2026-4394, 5426, 6505 | `otel/*` | 1.21.0 → 1.40–1.47 | PATH hijacking, утечка URL |

**Эксплуатируемость по текущему коду.** Это статический граф вызовов govulncheck, а не доказанный эксплойт. Для go-jose разбор JWT идёт после поиска подписи в БД (`/userinfo`, `/oauth2/token`), поэтому произвольный Bearer до парсера не доходит; client assertion в текущих клиентах не используется. SQL-инъекция pgx в текущих запросах не эксплуатируется: все запросы — константы с `$1`, dollar-quoted литералов нет. Пути `x/net/http2` и `grpc` в основном относятся к сценариям, которые сервис сейчас не использует напрямую (сервер за nginx на HTTP/1.1). Тем не менее это security-critical зависимости; обновление обязательно, пока уязвимости не стали достижимы из нового кода.

**Исправление:** поднять версии (`go get -u github.com/go-jose/go-jose/v3@v3.0.5 github.com/jackc/pgx/v5@v5.13.0 golang.org/x/net@v0.63.0 golang.org/x/crypto@v0.60.0 google.golang.org/grpc@latest go.opentelemetry.io/otel@latest`), `go mod tidy`, прогнать тесты и `-race`, выложить. Добавить `govulncheck` в CI как гейт (с allowlist и сроком для неустранимых).

---

### H-03 · Лимит 10/мин на `/oauth2/token` по IP блокирует server-to-server вход

**Где:** `sso/internal/httpapi/router.go:23-30,50`, `sso/internal/httpapi/middleware.go:75-88`, `sso/nginx-sso.conf:24-31`.

**Суть.** И приложение, и nginx ограничивают `/oauth2/token` до 10 запросов/мин **на IP**. OMR — confidential-клиент, обмен кода на токен идёт с бэкенда. На сервере OMR в `/etc/hosts` прописано `127.0.0.1 sso.dieza.net`, то есть все обмены приходят с одного `127.0.0.1`. Итог: не более 10 входов в минуту на весь OMR, 11-й получает 429; при параллельных входах или ретраях — тем более.

**Доказательство:** `/etc/hosts` (`127.0.0.1 sso.dieza.net # server-to-server к SSO минуя Cloudflare`), конфиг nginx, код лимитера. Фактическая нагрузка сейчас мала (7 запросов `/oauth2/token` за 7 дней, 429 в логах нет), поэтому проблема ещё не проявилась — это дефект проектирования, а не текущая авария.

**Влияние.** Отказ входа для пользователей OMR при нагрузке выше 10/мин; для iOS/других клиентов — аналогично, если обмен идёт с одного IP. Лимит также наказывает легитимные ретраи.

**Исправление:**
- не лимитировать аутентифицированные запросы confidential-клиентов по IP; лимитировать **неудачные** попытки по `client_id` (+ IP) и, при необходимости, по `client_secret`;
- для анонимных/неуспешных — burst 30–60/мин;
- отдельная зона nginx для `/oauth2/token` с адекватным rate и метрикой 429;
- тест: 30 последовательных обменов с `127.0.0.1` проходят.

---

## 5. Средние находки

### M-01 · `middleware.RealIP` доверяет подделываемым заголовкам

**Где:** `sso/internal/httpapi/router.go:32`; nginx передаёт только `X-Forwarded-For`, но не очищает `X-Real-IP`/`True-Client-IP`.

chi помечает `RealIP` как deprecated: он берёт `True-Client-IP`, затем `X-Real-IP`, затем левый `X-Forwarded-For`, не проверяя инфраструктуру (GHSA-3fxj-6jh8-hvhx, GHSA-rjr7-jggh-pgcp, GHSA-9g5q-2w5x-hmxf). Клиент может прислать `True-Client-IP: 1.2.3.4`; Cloudflare/nginx его не удаляют, приложение использует для лимитера. Это позволяет обходить лимиты на путях без nginx-ограничения (`/login/email/verify`, `/login/email/required`), сбрасывать bucket’ы лимитера и (после включения аудита) портить IP в журнале.

**Исправление:** заменить на `ClientIPFromXFFTrustedProxies` (доверять только XFF от nginx/CF) или в nginx явно `proxy_set_header X-Real-IP $remote_addr; proxy_set_header True-Client-IP "";`; тест на подделку заголовка.

### M-02 · Почта на `@dieza.net` не доставляется, очередь стоит

**Где:** DNS домена, postfix на sniper.

`dig MX dieza.net` пуст; A указывает на Cloudflare. Postfix пытается доставить `test@dieza.net` на `172.67.157.143:25` / `104.21.40.227:25` и получает timeout. В очереди с 06.12.2026 висит `9BADD1B9A96` (dsn 4.4.1, delay ~196 000 с). Исходящий 25 к Gmail/Yandex при этом открыт — проблема именно в домене без MX.

**Влияние.** Вход по почте для любого адреса `@dieza.net` не работает; письмо-тест не дошло за 3 дня. Мониторинга очереди нет, поэтому это осталось незамеченным.

**Исправление:** добавить MX для `dieza.net` (внешний почтовый провайдер) **или** local transport в postfix (`dieza.net smtp:[127.0.0.1]`/local delivery); `postqueue -f`; алерт на длину очереди и `status=deferred`; прогнать реальный magic-link на `@dieza.net` и на Gmail/Yandex.

### M-03 · Нет DKIM, DMARC `p=none`

SPF есть (`ip4:137.74.113.227 ~all`), DKIM-подписи и селектора нет, DMARC только мониторит (`p=none`). Внешние письма уходят без подписи; при попадании в спам вход по ссылке ломается, а домен остаётся удобным для подделки From.

**Исправление:** OpenDKIM/Rspamd + публикация селектора, затем `p=quarantine` после периода наблюдения; проверить `Authentication-Results` на Gmail/Yandex.

### M-04 · Журнал безопасности `sso_audit` не пишется

Таблица есть (`schema.hcl:811-873`), прод: 0 строк. В коде нет ни одной вставки. Нет следов входов, привязки почты, выдачи/отзыва токенов, отказов. Инциденты (включая H-01) невозможно расследовать, метрик безопасности нет.

**Исправление:** писать события `login`, `logout`, `email_attach`, `token_issue`, `token_revoke`, `login_failed` с `actor_id`, `client_id`, `ip` (из доверенного источника), `user_agent`, коротким `details`; не логировать токены/секреты.

### M-05 · Нет очистки истёкших записей

Прод: `sso_session` — 0 истёкших, `sso_login_token` — 3, `sso_auth_code` — 2, `sso_access_token` — 2, `sso_refresh_token` — 0, `sso_client_assertion` — 0. Джоба очистки нет. Таблицы будут расти вместе с TTL-мусором, индексы по `expires_at` не окупятся.

**Исправление:** cron/периодическая задача: удалять `expires_at < now() - interval '1 day'` из session/login_token/auth_code/access/refresh/pkce/oidc_request/assertion; наблюдать за размером.

### M-06 · Тесты могут давать ложное «зелёно» и зависать

- `internal/store/store_test.go:16-21`: без `SSO_TEST_DATABASE_URL` `TestMain` печатает сообщение и делает `os.Exit(0)` — пакет «ok» без единого теста.
- `internal/e2e/e2e_test.go:41-44` и `flow_test.go:42-45`: без DSN — `t.Skip`, то есть в CI без БД e2e/oidc тихо пропускаются.
- `internal/login/handlers_test.go:160`: `<-fm.sent` без таймаута — при ошибке БД тест не падает, а виснет (воспроизведено на устаревшей `dieza_sso_test`: серия FAIL и `panic: test timed out after 30s`).
- Схема в тестовую БД не применяется автоматически: на устаревшей БД получено 10+ ошибок `column ... does not exist`; CI маскирует это отдельным шагом `psql -f schema.sql`.

**Исправление:** падать без DSN (или явный `-short` с отдельным job), `t.Fatal` вместо `Skip` в CI, таймауты на всех каналах, автоматическое применение `schema.sql`/проверка версии схемы в `TestMain`.

### M-07 · Бэкапы только на том же сервере, восстановление не проверяется

`/usr/local/bin/dieza-backup.sh` (cron 03:17) делает daily-дампы SSO/OMR (14 дней) и tar ключей (7 копий) в `/var/backups/dieza-sso` — на том же диске. Offsite-копии нет, восстановление ни разу не проверялось. Потеря/шифрование сервера = потеря бэкапов; «бэкап без проверки — не бэкап».

**Исправление:** вывозить дампы и ключи за пределы хоста (S3/другой сервер, желательно с шифрованием), ежемесячно восстанавливать на staging со сверкой счётчиков и контрольной суммой, алерт на свежесть дампа.

### M-08 · Нет мониторинга и алертов

Есть только `journalctl` и `/healthz` (liveness), а также уведомления CI о выкладке. Нет метрик 401/403/5xx/429, ошибок входа, размера очереди postfix, срока сертификата, задержек БД. Пример: письмо в очереди висело 3 дня; всплеск 429 на token endpoint никто не увидит.

**Исправление:** минимально — алерты в Telegram по 5xx/429/очереди/сроку сертификата и внешний uptime-check; далее — Prometheus-метрики (`http_requests_total{code}`, `login_errors`, `token_429`, `db_pool`) или structured-логи с счётчиками.

### M-09 · Вход по magic-link без `return_to` ведёт на 404

`returnTo` по умолчанию возвращает `/` (`handlers.go:123-133`), а маршрута `/` в роутере нет (`router.go:36-59`). На проде `GET https://sso.dieza.net/` → **404**. Пользователь, открывший `/login` напрямую и вошедший по почте, после подтверждения попадает на 404.

**Исправление:** добавить `/` (лендинг или редирект на `/login`), после входа без `return_to` вести на понятную страницу «вы вошли»/`/login`.

### M-10 · Logout: CSRF и открытый редирект внутри `dieza.net`

`GET /logout` (`handlers.go:114-133`) удаляет сессию без CSRF/`id_token_hint`: достаточно перехода по внешней ссылке/редиректу, чтобы разлогинить пользователя. `allowedLogoutRedirect` (`handlers.go:135-149`) разрешает **любой** `*.dieza.net` и любой `scoreomr://` — при наличии пользовательского контента на поддомене это открытый редирект с доверенного домена.

**Исправление:** POST + CSRF (или `id_token_hint`), allowlist конкретных `post_logout_redirect_uri` клиентов вместо wildcard-поддоменов.

### M-11 · Политика сессий: 30 дней без idle-таймаута и ротации

`SSO_SESSION_TTL` по умолчанию 30 дней (`config.go:48`); нет idle-таймаута, нет ротации при привязке почты, нет «выйти везде» (`DeleteUserSessions` не используется). `sso_session.csrf` хранится, но не применяется.

**Исправление:** idle 7 дней + absolute 30, ротация cookie при изменении email/входа, кнопка logout-all, `__Host-` префикс для cookie.

### M-12 · Нет ограничения на частоту писем конкретному адресу

`/login/email/send` ограничен 10/мин на IP, но не на адрес; старые токены при повторной отправке не гасятся (`store/session.go:96-119`). Это позволяет заваливать чужой ящик письмами и держать несколько валидных ссылок.

**Исправление:** cooldown на адрес (например, 1/мин, 5/час), инвалидация предыдущих токенов адреса, отдельный лимит на «странные» адреса.

### M-13 · CI: нет сканеров, зависимости Actions не прибиты

`.github/workflows/ci-cd.yml:39-42`: `actions/checkout@v4`, `setup-go@v5`, `upload-artifact@v4` — плавающие теги, `postgres:19-alpine` — только major. Нет `gitleaks`, `govulncheck`, нет проверки дрейфа `schema.sql` ↔ HCL (T-03). Сканирование истории git сейчас чистое, но автоматически это не проверяется.

**Исправление:** пиннить Actions по SHA (Dependabot), образ Postgres по digest, добавить `govulncheck` (гейт) и `gitleaks`/`trufflehog`, шаг `atlas schema inspect … | diff - schema.sql`.

---

## 6. Низкие находки

| ID | Находка | Где | Что сделать |
|---|---|---|---|
| L-01 | PKCE обязателен только для public-клиентов; confidential может без PKCE (RFC 9700 рекомендует всем) | `oidc/provider.go:28` | включить `EnforcePKCE: true` после проверки клиентов |
| L-02 | Мёртвый код/колонки: `SetUserEmailVerified`, `DeleteUserSessions`, `sso_session.csrf`, `sso_consent` никогда не пишется | `store/session.go:90,163`, `schema.hcl:146` | удалить или задокументировать |
| L-03 | Лимитер при >10 000 ключей очищает всю карту — сброс лимитов | `httpapi/middleware.go:57` | LRU/периодическая чистка, не полный сброс |
| L-04 | Introspect доступен любому confidential-клиенту для токенов других клиентов (fosite не проверяет client_id токена) | `oidc/handlers.go:93-111` | ограничить introspection своими токенами/аудиторией |
| L-05 | `client_assertion`: `ON CONFLICT (jti) DO UPDATE` — гонка Valid→Set допускает повтор jti | `store/store.go:87-90` | `INSERT … ON CONFLICT DO NOTHING` + конфликт = отказ |
| L-06 | systemd 8.3 EXPOSED: нет `UMask`, `CapabilityBoundingSet`, `SystemCallFilter`, `MemoryMax`, `RestrictAddressFamilies` | `deploy/dieza-sso.service` | усилить unit, `UMask=0077` |
| L-07 | Ручной `deploy.sh` не делает дамп, не применяет схему, не пишет rollback.state, гоняет тесты без DSN (store пропускается) | `deploy/deploy.sh:10-24` | убрать/сделать обёрткой над CI-путём |
| L-08 | `LoadOrCreate`: при заданном `SSO_KEY_ID` выбор «самого нового» может сбиться; старые ключи никогда не удаляются | `oidc/keys.go:67` | упростить выбор, процедура вывода старых ключей |
| L-09 | CSP только на HTML-страницах и без `form-action`/`base-uri`/`object-src`; глобального CSP нет | `login/pages.go:64`, `httpapi/middleware.go:10-23` | дополнить директивы |
| L-10 | Документация расходится: README упоминает несуществующий `sso/data/`, `AGENTS.md` отсутствует, провайдеры в доке шире фактических | `sso/README.md:14`, `docs/*` | привести к факту |
| L-11 | Atlas apply без `SET lock_timeout`/`statement_timeout` для DDL (10s advisory-lock не защищает от ожидания блокировок таблиц); миграция идёт на живом сервисе | `deploy/ci/ci-deploy.sh:161` | `SET lock_timeout`, expand/contract, окно |
| L-12 | Логи не содержат IP/пользователя/клиента; нет счётчиков отказов; Telegram-ссылка — bearer на 24 ч | `httpapi/router.go:63-71`, `login/telegram.go:53` | структурные поля, аудит, короче окно/одноразовость |

---

## 7. Что сделано хорошо (подтверждено)

- **Схема:** 14 таблиц, все PK `bigint identity`, 13 FK, индексы на FK; прод, HCL и `schema.sql` синхронны; HCL на сервере побайтно совпадает с репозиторием.
- **Стабильный `sub`:** `sso_user.subject`, 13/13 совпадений с `account_identity('sso')` в OMR; PK не используется как `sub`.
- **Тесты:** на чистой схеме все пакеты зелёные, `-race` чистый, покрытие 74–94% в ключевых пакетах; e2e проверяет полный code→token→userinfo→revoke→refresh-reuse.
- **Деплой:** forced-command без shell, allowlist команд, проверка sha/VERSION/MANIFEST/ELF, дамп до выкладки, schema diff → lint → apply, health-проверка локально и публично, автоматический откат, `flock`.
- **Аутентификация:** PKCE для public, S256 only, allowlist redirect, refresh-ротация с отзывом цепочки при reuse, `state`/`nonce` через fosite, magic-link одноразовый, GET не гасит токен (защита от сканеров почты).
- **Веб-гигиена:** HttpOnly/Secure/SameSite cookie, CSRF на формах, `SafeReturnTo`, body limit 1 MiB, security headers, HSTS, `Referrer-Policy: no-referrer`, запросы не логируются с query.
- **Секреты:** `.env` 0600 root, ключи 0600/0700, роль БД без DDL/TRUNCATE, Postgres только на loopback, в git и во всех ревизиях секретов не найдено.
- **Эксплуатация:** daily-бэкапы и ключи присутствуют, сервис active, `NRestarts=0`, в журнале за 7 дней нет panic/fatal, TLS и certbot в порядке.

---

## 8. План исправлений

### P0 — 1–2 дня (безопасность входа)

1. H-01: запрет привязки почты без совпадения сессии; регрессионный тест; аудит-событие. **Критерий:** PoC не проходит.
2. H-02: обновить go-jose/pgx/x-net/x-crypto/otel/grpc, тесты + `-race`, выкладка. **Критерий:** `govulncheck` без достижимых critical/high.
3. H-03: снять per-IP лимит с аутентифицированного token endpoint, лимитировать отказы по `client_id`. **Критерий:** 30 обменов с 127.0.0.1 подряд.
4. M-02: MX/local transport для `dieza.net`, `postqueue -f`, тест magic-link на `@dieza.net`. **Критерий:** письмо доставлено, очередь пуста.

### P1 — неделя

5. M-01: доверенный IP только из XFF nginx/CF; очистка `X-Real-IP`/`True-Client-IP`; тест на спуфинг.
6. M-04: запись ключевых событий в `sso_audit`.
7. M-05: джоб очистки истёкших записей.
8. M-06: тесты падают без DSN, таймауты, авто-схема в TestMain, CI без skip.
9. M-09/M-10: маршрут `/`, POST+CSRF/id_token_hint для logout, allowlist logout-redirect.
10. M-03/M-08/M-07: DKIM, DMARC, алерты, offsite-бэкап и пробное восстановление.

### P2 — 2–4 недели

11. M-11: idle-таймаут, ротация cookie, logout-all.
12. M-12: троттлинг по адресу и инвалидация старых токенов.
13. M-13: пиннинг Actions/образов, gitleaks/govulncheck, проверка дрейфа schema.sql.
14. L-06/L-07/L-11: hardening systemd, судьба `deploy.sh`, `lock_timeout` в Atlas.

### P3 — бэклог

15. L-01 (PKCE всем), L-04 (introspection), L-05 (jti-гонка), L-02/L-08/L-09/L-10/L-12, удаление мёртвого кода.
16. Внешний OIDC conformance suite и пентест перед подключением сторонних клиентов.

---

## 9. Приложение: воспроизведение проверок

```sh
# Тесты на чистой БД
createdb -p 5433 sso_audit_test
psql -p 5433 -d sso_audit_test -v ON_ERROR_STOP=1 -f sso/internal/store/schema.sql
cd sso
SSO_TEST_DATABASE_URL='postgres://nikolai@127.0.0.1:5433/sso_audit_test?sslmode=disable' \
  go test -p 1 -count=1 -cover ./...
SSO_TEST_DATABASE_URL='...' go test -race -p 1 -count=1 ./...

# Уязвимости
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go run honnef.co/go/tools/cmd/staticcheck@latest ./...

# Схема
atlas schema diff --from 'postgres://…/sso_audit_test' --to 'file://schema.hcl' --dev-url 'postgres://…/dev'
ssh sniper 'sudo sh -c "…atlas schema diff --from $SSO_DATABASE_URL --to file:///opt/dieza-sso/schema.hcl --dev-url $DEV"'

# Прод
curl -sI https://sso.dieza.net/healthz
curl -s  https://sso.dieza.net/.well-known/openid-configuration
curl -s  https://sso.dieza.net/oauth2/keys
ssh sniper 'systemctl is-active dieza-sso; /opt/dieza-sso/sso version; sudo -u postgres psql -p 5433 -d dieza_sso -c "\d"'
ssh sniper 'sudo postqueue -p; sudo grep status=deferred /var/log/mail.log | tail'
ssh sniper 'systemd-analyze security dieza-sso'
```

**Проверка данных после любых будущих миграций:** сравнить `select subject from sso_user` с `select subject from account_identity where provider='sso'` в `dieza_omr` — наборы должны совпадать (сейчас 13/13).

---

**Итог:** сервис можно эксплуатировать, но до исправления H-01/H-02/H-03/M-02 его нельзя считать безопасным для роста аудитории. H-01 требует немедленного решения; H-02, H-03 и доставка почты — в том же спринте.

---

## 10. Открытое из аудита 07.12 и плана реализации

| ID | Что открыто | Критерий |
|---|---|---|
| B-05 | OMR iOS: в режиме OIDC `/auth/login?app=1` не отдаёт токен; нужны `ASWebAuthenticationSession`, `scoreomr://auth/callback`, PKCE | вход в iOS через SSO |
| S-01 | Нет ротации ключей подписи с перекрытием `kid` | в JWKS два `kid`, старый выводится после TTL токенов |
| S-04 | OMR: legacy-входы под `OMR_LEGACY_SSO` (репозиторий OMR) | маршруты отвечают 404/410 |
| T-02 | Нет автотеста миграций на копии дампа | регулярный прогон со сверкой счётчиков |
| S3 | Google/Apple без боевых креденшелов | вход проверен |
| S6 | Клиенты games/store/tabs/notes не подключены | вход каждого клиента проверен |

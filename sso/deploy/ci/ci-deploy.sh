#!/bin/sh
# Серверная часть автодеплоя SSO (GitHub Actions → сервер). Работает от root, вызывается ТОЛЬКО через
#   sudo /opt/dieza-sso/deploy/ci-deploy.sh <команда> ...
# из forced-command ключа пользователя sso-deploy (deploy/ci/setup-server.sh). Устанавливается на сервер
# администратором и принадлежит root: пользователь sso-deploy не может её изменить.
#
#   deploy <sha40>   читает tar.gz-пакет со stdin (bin/sso, schema.hcl, VERSION, MANIFEST), выкладывает
#   rollback         возвращает предыдущий бинарник из последней резервной копии (схема БД не откатывается)
#   status           версия на проде, последние выкладки, состояние сервиса
#
# Трогает только SSO: /opt/dieza-sso/sso, dieza-sso.service, БД dieza_sso (:5433).
# Схема применяется декларативно: atlas schema diff → schema-lint → atlas schema apply (schema.hcl —
# источник истины), поэтому изменения схемы обязаны быть expand/contract: откат возвращает только код.
# Другие проекты на сервере не останавливаются и не перезапускаются.
set -eu

ROOT=/opt/dieza-sso
BIN=$ROOT/sso
BACKUPS=/var/backups/dieza-sso
LOG=$ROOT/deployed.log
STATE=$ROOT/rollback.state
LOCK=/var/lock/sso-deploy.lock
LOCAL_HEALTH=http://127.0.0.1:8160/healthz
PUBLIC_HEALTH=https://sso.dieza.net/healthz
PUBLIC_RESOLVE=sso.dieza.net:443:127.0.0.1
PGBIN=/usr/lib/postgresql/19/bin
PGPORT=5433
PGDB=dieza_sso
MAX_BUNDLE=$((100 * 1024 * 1024))
KEEP_DUMPS=30
KEEP_BACKUPS=3

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
fail() { say "ОШИБКА: $*"; exit 1; }
mask() { sed 's#postgres://[^[:space:]"]*#<url>#g'; }

[ "$(id -u)" = 0 ] || fail 'нужен root (вызывать через sudo)'
cmd=${1:-}
case "$cmd" in
    deploy|rollback|status) ;;
    *) fail 'usage: ci-deploy.sh deploy <sha40> | rollback | status' ;;
esac

if [ "$cmd" = status ]; then
    say "на проде: $(tail -n 1 "$LOG" 2>/dev/null || echo 'нет записей')"
    tail -n 5 "$LOG" 2>/dev/null || :
    systemctl is-active dieza-sso || :
    "$BIN" version 2>/dev/null || :
    exit 0
fi

# Одновременная выкладка запрещена: одна блокировка на сервере.
exec 9>"$LOCK"
flock -n 9 || fail 'другая выкладка уже идёт (блокировка занята)'

health() {
    # health <секунд>: локальный и публичный /healthz = 200, сервис active
    n=$1 i=0
    while [ "$i" -lt "$n" ]; do
        l=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$LOCAL_HEALTH" || true)
        if [ "$l" = 200 ] && systemctl is-active --quiet dieza-sso; then
            p=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$PUBLIC_RESOLVE" "$PUBLIC_HEALTH" || true)
            [ "$p" = 200 ] && return 0
        fi
        i=$((i + 2)); sleep 2
    done
    return 1
}

journal_clean() {
    # journal_clean <since>: в журнале сервиса нет panic/fatal
    bad=$(journalctl -u dieza-sso --no-pager --since "$1" 2>/dev/null | grep -ci 'panic\|fatal error' || true)
    [ "${bad:-0}" = 0 ]
}

restore_from_state() {
    # Возвращает бинарник из резервной копии, записанной в $STATE.
    [ -f "$STATE" ] || fail 'нет файла rollback.state: откатывать нечего'
    # shellcheck disable=SC1090
    . "$STATE"
    [ -f "${BIN}.pre-${NEW7}" ] || fail "нет резервной копии ${BIN}.pre-${NEW7}"
    install -m 755 "${BIN}.pre-${NEW7}" "${BIN}.rollback" && mv -f "${BIN}.rollback" "$BIN"
    say "восстановлен бинарник из sso.pre-${NEW7}"
    systemctl restart dieza-sso
}

if [ "$cmd" = rollback ]; then
    say 'ручной откат на предыдущую версию'
    restore_from_state
    health 60 || fail 'после отката сервис не здоров: нужен ручной разбор'
    # shellcheck disable=SC1090
    . "$STATE"
    echo "$(date -Is) $PREV rollback (с $NEW)" >>"$LOG"
    say "откат выполнен: на проде снова ${PREV:-неизвестно}"
    exit 0
fi

# ---------- deploy ----------
sha=${2:-}
case "$sha" in *[!0-9a-f]*) fail 'sha: только hex' ;; esac
[ "${#sha}" = 40 ] || fail 'sha должен быть полным (40 символов)'
sha7=$(printf '%s' "$sha" | cut -c1-7)
ts=$(date +%Y%m%d-%H%M%S)

stage=$(mktemp -d /var/tmp/sso-deploy.XXXXXX)
trap 'rm -rf "$stage"' EXIT
say "выкладка $sha7: приём пакета"
head -c "$((MAX_BUNDLE + 1))" >"$stage/bundle.tgz"
[ "$(wc -c <"$stage/bundle.tgz")" -le "$MAX_BUNDLE" ] || fail 'пакет слишком большой'
[ "$(wc -c <"$stage/bundle.tgz")" -gt 1000 ] || fail 'пакет пуст'
# Содержимое пакета: только относительные пути без «..», без ссылок и устройств.
tar -tzvf "$stage/bundle.tgz" >"$stage/list.txt" 2>/dev/null || fail 'пакет не читается как tar.gz'
awk '{print $1}' "$stage/list.txt" | grep -qv '^[-d]' && fail 'в пакете есть ссылки или специальные файлы'
tar -tzf "$stage/bundle.tgz" | grep -E '(^/|(^|/)\.\.(/|$))' >/dev/null && fail 'в пакете небезопасные пути'
mkdir "$stage/x"
tar -xzf "$stage/bundle.tgz" -C "$stage/x" --no-same-owner --no-same-permissions
cd "$stage/x"
[ "$(cat VERSION 2>/dev/null)" = "$sha" ] || fail 'VERSION пакета не равен sha'
sha256sum -c MANIFEST >/dev/null 2>&1 || fail 'контрольные суммы пакета не сошлись'
[ -x bin/sso ] || fail 'в пакете нет bin/sso'
case "$(file -b bin/sso)" in *'ELF 64-bit LSB'*x86-64*) ;; *) fail 'bin/sso не Linux x86-64 ELF' ;; esac
say 'пакет проверен'

avail=$(df -Pm "$BACKUPS" | awk 'NR==2{print $4}')
[ "${avail:-0}" -gt 1024 ] || fail "мало места на диске резервных копий (${avail:-?} МБ)"
prev=$(tail -n 1 "$LOG" 2>/dev/null | awk '{print $2}' || true)
say "сейчас на проде: ${prev:-неизвестно}"

# Резервная копия БД — всегда, до перезапуска.
dump="$BACKUPS/predeploy-$sha7-$ts.dump"
say "резервная копия БД: $dump"
runuser -u postgres -- "$PGBIN/pg_dump" -p "$PGPORT" -Fc "$PGDB" >"$dump"
[ -s "$dump" ] || fail 'дамп БД пуст'
chmod 600 "$dump"
ls -1t "$BACKUPS"/predeploy-*.dump 2>/dev/null | tail -n +"$((KEEP_DUMPS + 1))" | xargs -r rm -f

# Схема: декларативный Atlas (schema.hcl — источник истины). План → гейт → apply.
# Откат возвращает только код, поэтому изменения схемы обязаны быть expand/contract.
[ -f schema.hcl ] || fail 'в пакете нет schema.hcl'
url=$(grep -m1 '^SSO_DATABASE_URL=' "$ROOT/.env" 2>/dev/null | cut -d= -f2- || true)
[ -n "$url" ] || fail 'в /opt/dieza-sso/.env нет SSO_DATABASE_URL'
devurl=$(printf '%s' "$url" | sed 's#/dieza_sso\([?#]\)#/dieza_sso_dev\1#')
[ "$devurl" != "$url" ] || fail 'не удалось вывести URL dev-БД из SSO_DATABASE_URL (ожидается .../dieza_sso?...)'
atlas=${ATLAS:-/usr/local/bin/atlas}
[ -x "$atlas" ] || fail "нет Atlas CLI ($atlas): поставьте последнюю бесплатную сборку на сервер"
runuser -u postgres -- "$PGBIN/psql" -p "$PGPORT" -Atc "select 1 from pg_database where datname='dieza_sso_dev'" | grep -q 1 \
    || fail 'нет пустой dev-БД dieza_sso_dev для Atlas (createdb -p 5433 dieza_sso_dev)'
plan="$stage/schema-plan.sql"
if ! "$atlas" schema diff --from "$url" --to "file://$PWD/schema.hcl" --dev-url "$devurl" \
        --exclude atlas_schema_revisions >"$plan" 2>&1; then
    mask <"$plan" >&2
    fail 'schema diff не выполнился'
fi
mask <"$plan" >"$plan.masked" && mv -f "$plan.masked" "$plan"
if grep -q '^Schemas are synced' "$plan"; then
    say 'схема совпадает с schema.hcl'
else
    "$ROOT/deploy/ci/schema-lint.sh" "$plan" \
        || fail 'schema-lint: в плане разрушающие изменения без /opt/dieza-sso/deploy/atlas/ALLOW_DESTRUCTIVE'
    say 'применяю schema.hcl (Atlas schema apply)'
    if ! "$atlas" schema apply --url "$url" --to "file://$PWD/schema.hcl" --dev-url "$devurl" \
            --exclude atlas_schema_revisions --auto-approve >"$stage/schema-apply.log" 2>&1; then
        mask <"$stage/schema-apply.log" >&2
        fail 'schema apply не применился (дамп БД уже снят)'
    fi
    mask <"$stage/schema-apply.log"
fi
install -m 0644 schema.hcl "$ROOT/schema.hcl.new" && mv -f "$ROOT/schema.hcl.new" "$ROOT/schema.hcl"

# Резервная копия бинарника; точка отката записывается в $STATE.
if [ -f "$BIN" ]; then
    cp -p "$BIN" "${BIN}.pre-$sha7"
    ls -1t "${BIN}".pre-* 2>/dev/null | tail -n +"$((KEEP_BACKUPS + 1))" | xargs -r rm -f
fi
printf 'NEW=%s\nNEW7=%s\nPREV=%s\nDUMP=%s\nWHEN=%s\n' "$sha" "$sha7" "${prev:-}" "$dump" "$ts" >"$STATE"

started=$(date '+%Y-%m-%d %H:%M:%S')
say 'установка бинарника и перезапуск dieza-sso'
install -m 755 bin/sso "$ROOT/sso.new" && mv -f "$ROOT/sso.new" "$ROOT/sso"
systemctl restart dieza-sso

if health 60 && journal_clean "$started"; then
    echo "$(date -Is) $sha7 deploy" >>"$LOG"
    say "ГОТОВО: на проде $sha7; откат: ci-deploy.sh rollback; дамп БД: $dump"
    exit 0
fi

say 'ПРОВЕРКА ПОСЛЕ ВЫКЛАДКИ НЕ ПРОШЛА: автоматический откат'
journalctl -u dieza-sso --no-pager --since "$started" 2>/dev/null | tail -n 30 || :
restore_from_state
if health 60; then
    echo "$(date -Is) ${prev:-unknown} auto-rollback (неудачная выкладка $sha7)" >>"$LOG"
    fail "выкладка $sha7 не прошла проверку; автоматически возвращено ${prev:-предыдущее состояние}"
fi
echo "$(date -Is) BROKEN auto-rollback-failed ($sha7)" >>"$LOG"
fail "выкладка $sha7 не прошла проверку, и откат не восстановил здоровье: нужно вмешательство (дамп БД: $dump)"

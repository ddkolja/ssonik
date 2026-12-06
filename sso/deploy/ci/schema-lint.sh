#!/bin/sh
# Гейт разрушающих изменений для декларативного Atlas SSO.
#   schema-lint.sh <план.sql>
# План — вывод `atlas schema diff`. Разрушающие операции блокируются, если нет
# ALLOW_DESTRUCTIVE с причиной (по умолчанию /opt/dieza-sso/deploy/atlas/ALLOW_DESTRUCTIVE).
set -eu
plan=${1:?usage: schema-lint.sh <schema-plan.sql>}
allow=${SSO_ALLOW_DESTRUCTIVE:-/opt/dieza-sso/deploy/atlas/ALLOW_DESTRUCTIVE}
if [ -s "$allow" ]; then
    printf 'schema-lint: разрешено (%s): %s\n' "$allow" "$(head -n 1 "$allow")"
    exit 0
fi
if [ ! -f "$plan" ]; then
    printf 'schema-lint: нет файла плана %s\n' "$plan" >&2
    exit 1
fi
bad=$(grep -Ev '^[[:space:]]*(--|#|$)' "$plan" | grep -Eic \
    'DROP[[:space:]]+(TABLE|COLUMN)|RENAME|ALTER[[:space:]]+COLUMN[^;]*[[:space:]]+TYPE|SET[[:space:]]+NOT[[:space:]]+NULL|TRUNCATE|DELETE[[:space:]]+FROM' || true)
if [ "${bad:-0}" != 0 ]; then
    printf 'schema-lint: в плане есть разрушающие операции (%s):\n' "$bad" >&2
    grep -Ein 'DROP[[:space:]]+(TABLE|COLUMN)|RENAME|ALTER[[:space:]]+COLUMN[^;]*[[:space:]]+TYPE|SET[[:space:]]+NOT[[:space:]]+NULL|TRUNCATE|DELETE[[:space:]]+FROM' "$plan" >&2 || true
    printf 'Нужно expand/contract или /opt/dieza-sso/deploy/atlas/ALLOW_DESTRUCTIVE с причиной.\n' >&2
    exit 1
fi
echo 'schema-lint: OK'

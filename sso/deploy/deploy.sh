#!/usr/bin/env bash
# Выкладка SSO на сервер. Запускать только после подтверждения владельца.
#   deploy.sh [host]   по умолчанию sniper
# Шаги: сборка linux/amd64 → scp → установка с сохранением .prev → применение схемы → рестарт → проверка.
set -euo pipefail
HOST="${1:-sniper}"
cd "$(dirname "$0")/.."
REV="$(git rev-parse --short HEAD)"

go vet ./... && go test -p 1 -count=1 ./... >/dev/null
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$REV" -o bin/sso-linux ./cmd/sso

scp -q bin/sso-linux "$HOST:/tmp/sso.new"
scp -q schema.hcl "$HOST:/tmp/sso-schema.hcl"
ssh "$HOST" 'set -e
  [ -f /opt/dieza-sso/sso ] && sudo cp -p /opt/dieza-sso/sso /opt/dieza-sso/sso.prev
  sudo install -m 0755 /tmp/sso.new /opt/dieza-sso/sso
  sudo install -m 0644 /tmp/sso-schema.hcl /opt/dieza-sso/schema.hcl
  rm -f /tmp/sso.new /tmp/sso-schema.hcl
  sudo systemctl restart dieza-sso
  sleep 2
  systemctl is-active dieza-sso
  curl -sf http://127.0.0.1:8160/healthz'
echo "выложено $REV на $HOST"
echo "схему применять отдельно: atlas schema apply --dry-run, затем без него (см. docs/implementation-plan.md P6-06)"

# Тестовая БД: SSO_TEST_DATABASE_URL (схема из internal/store/schema.sql).
# -p 1: пакеты делят одну тестовую БД и чистят её, параллельно нельзя.
.PHONY: build vet fmt test check

build:
	go build ./...

vet:
	go vet ./...

fmt:
	gofmt -l .

test:
	go test -p 1 -count=1 ./...

check: build vet test

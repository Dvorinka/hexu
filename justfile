set shell := ["bash", "-cu"]

default: test

backend-build:
	mkdir -p .cache/go-tmp bin
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/torq-api ./cmd/torq-api
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/torq ./cmd/torq
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/torq-scan-worker ./cmd/torq-scan-worker
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/torq-sandbox ./cmd/torq-sandbox

backend-test:
	mkdir -p .cache/go-tmp
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go test ./...
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go vet ./...

web-install:
	cd apps/web && pnpm install

web-generate:
	cd apps/web && pnpm generate

web-test:
	cd apps/web && pnpm typecheck && pnpm lint && pnpm build

test: backend-test web-test

compose-up:
	docker compose -f deployments/docker-compose.yml up -d postgres

api:
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go run ./cmd/torq-api

web:
	cd apps/web && pnpm dev

migrate:
	docker exec -i torq-postgres psql -U torq -d torq -c 'select * from goose_db_version order by id desc limit 5'

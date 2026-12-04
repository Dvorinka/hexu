set shell := ["bash", "-cu"]

default: test

backend-build:
	mkdir -p .cache/go-tmp bin
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/hexu-api ./cmd/hexu-api
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/hexu ./cmd/hexu
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/hexu-scan-worker ./cmd/hexu-scan-worker
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/hexu-mcp ./cmd/hexu-mcp
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/hexu-sandbox ./cmd/hexu-sandbox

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
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go run ./cmd/hexu-api

web:
	cd apps/web && pnpm dev

migrate:
	docker exec -i hexu-postgres psql -U hexu -d hexu -c 'select * from goose_db_version order by id desc limit 5'

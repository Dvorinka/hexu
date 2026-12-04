FROM node:26-alpine AS web
WORKDIR /build/apps/web
COPY apps/web/package.json apps/web/pnpm-lock.yaml* ./
RUN corepack enable && corepack prepare pnpm@12.21.0 --activate && pnpm install --frozen-lockfile=false
COPY apps/web ./
COPY openapi.yaml ../../openapi.yaml
RUN pnpm generate && pnpm build

FROM golang:1.27-alpine AS backend
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /build/apps/web/dist ./apps/web/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/torq-api ./cmd/torq-api && \
    CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/torq ./cmd/torq

FROM alpine:3.23
RUN adduser -D -u 10001 torq && mkdir -p /var/lib/torq/artifacts && chown -R torq:torq /var/lib/torq
USER torq
COPY --from=backend /out/torq-api /usr/local/bin/torq-api
COPY --from=backend /out/torq /usr/local/bin/torq
COPY --from=backend /src/apps/web/dist /var/lib/torq/web
ENV TORQ_WEB_DIR=/var/lib/torq/web
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/torq-api"]

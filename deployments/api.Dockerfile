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
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/hexu-api ./cmd/hexu-api && \
    CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/hexu ./cmd/hexu

FROM alpine:3.24
RUN adduser -D -u 10001 hexu && mkdir -p /var/lib/hexu/artifacts && chown -R hexu:hexu /var/lib/hexu
USER hexu
COPY --from=backend /out/hexu-api /usr/local/bin/hexu-api
COPY --from=backend /out/hexu /usr/local/bin/hexu
COPY --from=backend /src/apps/web/dist /var/lib/hexu/web
ENV HEXU_WEB_DIR=/var/lib/hexu/web
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hexu-api"]

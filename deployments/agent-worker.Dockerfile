# Hardened agent-worker image: hexu-agent-worker only, rootless.
# The agent provider CLI (if any) is operator-supplied; no credentials are baked in.
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/hexu-agent-worker ./cmd/hexu-agent-worker

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata git && \
    adduser -D -u 10001 hexu && \
    mkdir -p /var/lib/hexu/work && chown -R hexu:hexu /var/lib/hexu
USER hexu
COPY --from=builder --chmod=0755 /out/hexu-agent-worker /usr/local/bin/hexu-agent-worker
ENV HEXU_AGENT_WORKER_WORK_DIR=/var/lib/hexu/work HEXU_AGENT_WORKER_ALLOW_APPLY=false
ENTRYPOINT ["/usr/local/bin/hexu-agent-worker"]

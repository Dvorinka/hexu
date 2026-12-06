# Opt-in external Renovate worker container (ADR 0002).
# hexu-update-worker (MIT) stays strictly separated from Renovate (AGPL-3.0-only).
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/hexu-update-worker ./cmd/hexu-update-worker

FROM renovate/renovate:39.0.0
USER root
COPY --from=builder --chmod=0755 /out/hexu-update-worker /usr/local/bin/hexu-update-worker
RUN mkdir -p /work && chown 1000:1000 /work && chmod 0700 /work
USER 1000:1000
ENV HEXU_UPDATE_WORKER_RENOVATE=renovate \
    HEXU_UPDATE_WORKER_WORK_DIR=/work \
    HEXU_UPDATE_WORKER_ALLOW_APPLY=false
ENTRYPOINT ["/usr/local/bin/hexu-update-worker"]

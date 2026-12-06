FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/hexu ./cmd/hexu

FROM alpine:3.23
RUN apk add --no-cache ca-certificates git \
    && adduser -D -u 10001 hexu
USER hexu
WORKDIR /workspace
COPY --from=builder /out/hexu /usr/local/bin/hexu
ENTRYPOINT ["/usr/local/bin/hexu"]
CMD ["help"]

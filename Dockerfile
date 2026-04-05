# ──────────────────────────────────────────────────────────────────────────────
# Stage 1: Build
# ──────────────────────────────────────────────────────────────────────────────
FROM golang:1.25-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath \
    -ldflags "-s -w -X go-sec-orch/pkg/engine.Version=$(cat VERSION 2>/dev/null || echo '1.0.0')" \
    -o /go-sec-orch .

# ──────────────────────────────────────────────────────────────────────────────
# Stage 2: Runtime (distroless for minimal attack surface)
# ──────────────────────────────────────────────────────────────────────────────
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /go-sec-orch /usr/local/bin/go-sec-orch

# Read-only filesystem, non-root user
USER nonroot:nonroot

# Default: run help
ENTRYPOINT ["/usr/local/bin/go-sec-orch"]
CMD ["help"]

# Labels for container metadata
LABEL org.opencontainers.image.title="go-sec-orch" \
      org.opencontainers.image.description="Enterprise Security Orchestrator / Release Gatekeeper" \
      org.opencontainers.image.vendor="Security Engineering" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.source="https://github.com/example/go-sec-orch"

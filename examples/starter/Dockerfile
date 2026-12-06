# syntax=docker/dockerfile:1.7
# CIS Docker Benchmark v1.8.0 hardened multi-stage build for Butterfly Starter.

FROM golang:1.27-bookworm AS builder

WORKDIR /src

# Cache Go module downloads separately for reproducible builds.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Pure-Go static binary (modernc.org/sqlite requires no CGO).
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/starter \
    ./examples/starter

# Minimal distroless runtime image with non-root user (UID/GID 65532) and CA roots.
FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="Butterfly Starter" \
      org.opencontainers.image.description="Single-binary headless Go API built with Butterfly" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app

COPY --from=builder --chown=65532:65532 /out/starter /app/starter

USER 65532:65532

ENV BUTTERFLY_ENV=production \
    BUTTERFLY_DEBUG=false \
    BUTTERFLY_SERVER_HOST=0.0.0.0 \
    BUTTERFLY_SERVER_PORT=8080

EXPOSE 8080

ENTRYPOINT ["/app/starter"]
CMD ["serve"]

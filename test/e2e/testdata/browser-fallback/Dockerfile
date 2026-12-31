# Lightweight test image for browser fallback verification.
# Tests that vigolium spidering finds system-installed chromium
# when the embedded browser binary is unavailable (e.g., ARM64 Linux).

FROM golang:1.27-alpine AS builder

RUN apk add --no-cache git make

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

# jstangle_stub: these images exercise browser fallback, not the jstangle
# helper, whose linux blobs are only packed for release builds.
RUN CGO_ENABLED=0 GOOS=linux go build -tags jstangle_stub \
    -ldflags "-s -w" \
    -o /out/vigolium ./cmd/vigolium

# Runtime: Debian with system chromium (no embedded browser)
FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        chromium \
        ca-certificates \
        fonts-liberation \
        dumb-init \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/vigolium /usr/local/bin/vigolium

WORKDIR /root
ENTRYPOINT ["dumb-init", "--"]

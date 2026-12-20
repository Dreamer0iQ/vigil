# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.BuildDate=${BUILD_DATE}" \
    -o /out/vigil ./cmd/vigil

FROM alpine:3.22

RUN apk update && apk upgrade --no-cache \
    && apk add --no-cache ca-certificates wget \
    && addgroup -S vigil \
    && adduser -S -G vigil -h /var/lib/vigil -s /sbin/nologin vigil \
    && mkdir -p /etc/vigil /var/lib/vigil \
    && chown -R vigil:vigil /etc/vigil /var/lib/vigil

COPY --from=builder /out/vigil /usr/local/bin/vigil

USER vigil
WORKDIR /var/lib/vigil

EXPOSE 9090 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget --no-check-certificate -qO- https://127.0.0.1:9090/api/health >/dev/null 2>&1 || wget -qO- http://127.0.0.1:9090/api/health >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/vigil"]
CMD ["start"]

# syntax=docker/dockerfile:1
#
# Hub-only distroless nonroot container image (UID 65532, zero shell/OS tools).
# Runs vigil exclusively as a central Hub control plane for remote native nodes.
# Local host protection (`solo` and `node` roles) requires native Linux systemd
# installation for host /proc, fanotify, systemd, UFW/nftables, and package managers.

FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS builder

WORKDIR /src

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN mkdir -m 0700 -p /out/etc-vigil /out/var-lib-vigil \
    && CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.BuildDate=${BUILD_DATE}" \
    -o /out/vigil ./cmd/vigil

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=builder --chown=65532:65532 /out/etc-vigil /etc/vigil
COPY --from=builder --chown=65532:65532 /out/var-lib-vigil /var/lib/vigil
COPY --from=builder /out/vigil /bin/vigil

ENV VIGIL_ROLE=hub \
    VIGIL_WEB_LISTEN=0.0.0.0:9090

USER nonroot:nonroot
WORKDIR /var/lib/vigil

EXPOSE 9090 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/bin/vigil", "healthcheck", "--config", "/etc/vigil/config.yaml"]

ENTRYPOINT ["/bin/vigil"]
CMD ["start", "--config", "/etc/vigil/config.yaml"]

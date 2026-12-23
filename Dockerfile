# ---- Stage 0: fetch sing-box musl binary for target architecture ----
FROM --platform=$BUILDPLATFORM alpine:3.21 AS singbox-fetcher
ARG SING_BOX_VERSION=1.14.11
ARG TARGETARCH
RUN apk add --no-cache ca-certificates curl tar && \
    ARCH="${TARGETARCH:-amd64}" && \
    case "${ARCH}" in \
      amd64) SB_ARCH="amd64" ;; \
      arm64) SB_ARCH="arm64" ;; \
      *) echo "unsupported arch: ${ARCH}" >&2; exit 1 ;; \
    esac && \
    mkdir -p /tmp/sb && \
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-${SB_ARCH}-musl.tar.gz" -o /tmp/sing-box.tar.gz && \
    tar -xzf /tmp/sing-box.tar.gz -C /tmp/sb && \
    mv /tmp/sb/*/sing-box /out-sing-box && \
    chmod 0755 /out-sing-box

# ---- Stage 1: build Go binary with CGO AMR-NB + PC/SC ----
FROM golang:1.26-trixie AS go-builder
RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc g++ libpcsclite-dev pkg-config ca-certificates && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src

COPY go.mod go.sum ./
COPY core ./core
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 \
    go build -tags pcsc -trimpath -ldflags "-s -w" \
    -o /out/vowifi-gw ./cmd/vowifi-gw

# ---- Stage 2: minimal runtime (Debian Trixie ships pcsc-lite 2.3.x) ----
FROM debian:trixie-slim
LABEL org.opencontainers.image.source="https://github.com/sfdio/vowifi-gw" \
      org.opencontainers.image.description="VoWiFi-to-SIP gateway powered by NekokoLPA 2 core, sipgo, and sing-box" \
      org.opencontainers.image.licenses="MIT"
RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates tzdata pcscd libpcsclite1 libccid && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /data /run/pcscd

COPY --from=go-builder /out/vowifi-gw /usr/local/bin/vowifi-gw
COPY --from=singbox-fetcher /out-sing-box /usr/local/bin/sing-box
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/vowifi-gw /usr/local/bin/sing-box /usr/local/bin/entrypoint.sh

ENV VOWIFI_LISTEN_ADDR=0.0.0.0:8090 \
    VOWIFI_DATA_DIR=/data \
    VOWIFI_SIP_PORT=5068 \
    VOWIFI_RTP_START=20000 \
    VOWIFI_RTP_END=20099 \
    VOWIFI_SING_BOX_BIN=/usr/local/bin/sing-box

VOLUME ["/data"]
EXPOSE 8090/tcp 5068/udp 5068/tcp 20000-20099/udp
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

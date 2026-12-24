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

# ---- Stage 0b: fetch lpac binary for target architecture ----
FROM --platform=$BUILDPLATFORM alpine:3.21 AS lpac-fetcher
ARG LPAC_VERSION=2.3.0
ARG TARGETARCH
RUN apk add --no-cache ca-certificates curl unzip && \
    ARCH="${TARGETARCH:-amd64}" && \
    case "${ARCH}" in \
      amd64) LPAC_ARCH="x86_64" ;; \
      arm64) LPAC_ARCH="aarch64" ;; \
      *) echo "unsupported arch: ${ARCH}" >&2; exit 1 ;; \
    esac && \
    mkdir -p /tmp/lpac && \
    curl -fsSL "https://github.com/estkme-group/lpac/releases/download/v${LPAC_VERSION}/lpac-linux-${LPAC_ARCH}.zip" -o /tmp/lpac.zip && \
    unzip -q /tmp/lpac.zip -d /tmp/lpac && \
    mv /tmp/lpac/lpac /out-lpac && \
    chmod 0755 /out-lpac

# ---- Stage 1: build Go binary with CGO AMR-NB + AMR-WB + PC/SC ----
FROM golang:1.26-trixie AS go-builder
RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc g++ libpcsclite-dev libvo-amrwbenc-dev libopencore-amrwb-dev pkg-config ca-certificates && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src

COPY go.mod go.sum ./
COPY core ./core
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 \
    go build -tags "pcsc amrwb" -trimpath -ldflags "-s -w" \
    -o /out/vowifi-gw ./cmd/vowifi-gw

# ---- Stage 2: minimal runtime (Debian Trixie ships pcsc-lite 2.3.x) ----
FROM debian:trixie-slim
LABEL org.opencontainers.image.source="https://github.com/sfdio/vowifi-gw" \
      org.opencontainers.image.description="VoWiFi-to-SIP gateway powered by NekokoLPA 2 core, sipgo, and sing-box" \
      org.opencontainers.image.licenses="MIT"
RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates tzdata pcscd libpcsclite1 libccid libcurl4t64 libvo-amrwbenc0 libopencore-amrwb0 && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /data /run/pcscd

COPY --from=go-builder /out/vowifi-gw /usr/local/bin/vowifi-gw
COPY --from=singbox-fetcher /out-sing-box /usr/local/bin/sing-box
COPY --from=lpac-fetcher /out-lpac /usr/local/bin/lpac
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/vowifi-gw /usr/local/bin/sing-box /usr/local/bin/lpac /usr/local/bin/entrypoint.sh && \
    LPAC_APDU=stdio LPAC_HTTP=stdio /usr/local/bin/lpac version

ENV VOWIFI_LISTEN_ADDR=0.0.0.0:8090 \
    VOWIFI_DATA_DIR=/data \
    VOWIFI_SIP_PORT=5068 \
    VOWIFI_RTP_START=20000 \
    VOWIFI_RTP_END=20099 \
    VOWIFI_SING_BOX_BIN=/usr/local/bin/sing-box \
    VOWIFI_LPAC_BIN=/usr/local/bin/lpac

VOLUME ["/data"]
EXPOSE 8090/tcp 5068/udp 5068/tcp 20000-20099/udp
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

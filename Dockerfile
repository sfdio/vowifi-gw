# syntax=docker/dockerfile:1
# Build: docker build -t vowifid .   (cgo: PC/SC + AMR-NB compiled from core/third_party/opencore-amr)
# HD image with AMR-WB and sing-box: docker build --target hd -t vowifid:hd .
# Run (AT modem):  docker run -d --name vowifid --device /dev/ttyUSB2 \
#   -v /etc/vowifid:/etc/vowifid:ro -v vowifid-data:/var/lib/vowifid -p 127.0.0.1:7575:7575 vowifid
# Run (PC/SC): add -v /run/pcscd:/run/pcscd (host pcscd) .
FROM golang:1.26-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc g++ libpcsclite-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
COPY core/third_party/swu-go/go.mod core/third_party/swu-go/go.sum core/third_party/swu-go/
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -tags pcsc -trimpath -ldflags "-s -w" -o /out/vowifid ./cmd/vowifid

# Build the optional integration target with the official release binary.
# Validate the complete archive before extracting the only file we execute.
FROM build AS hd-test
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends libvo-amrwbenc0 libopencore-amrwb0 curl && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    arch="$TARGETARCH"; \
    case "$arch" in \
      amd64) digest=735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef ;; \
      arm64) digest=93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578 ;; \
      *) echo "Unsupported sing-box architecture: $arch" >&2; exit 1 ;; \
    esac; \
    name="sing-box-1.14.10-linux-$arch"; \
    curl -fsSL --retry 3 -o /tmp/sb.tgz "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/$name.tar.gz"; \
    echo "$digest  /tmp/sb.tgz" | sha256sum -c -; \
    tar -xzf /tmp/sb.tgz -C /out --strip-components=1 "$name/sing-box"; \
    /out/sing-box version
RUN CGO_ENABLED=1 VOWIFID_REQUIRE_AMRWB=1 VOWIFID_SINGBOX=/out/sing-box \
    go test -v -count=1 -tags pcsc -run 'Test(Wideband|RealSingBox|ConvertFrames)' \
    ./core/internal/vowifi/imscore ./internal/pcm16 ./internal/web ./internal/egress

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends libpcsclite1 libstdc++6 ca-certificates && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /var/lib/vowifid --shell /usr/sbin/nologin vowifid \
 && mkdir -p /var/lib/vowifid /etc/vowifid && chown vowifid:vowifid /var/lib/vowifid && chmod 700 /var/lib/vowifid
COPY --from=build /out/vowifid /usr/local/bin/vowifid
COPY deploy/config.example.yaml /etc/vowifid/config.example.yaml
# The serial device must be readable by this user (e.g. --group-add dialout's GID).
USER vowifid
VOLUME ["/var/lib/vowifid"]
EXPOSE 7575
ENTRYPOINT ["/usr/local/bin/vowifid"]
CMD ["-config", "/etc/vowifid/config.yaml"]

FROM runtime AS hd
USER root
RUN apt-get update && apt-get install -y --no-install-recommends libvo-amrwbenc0 libopencore-amrwb0 && rm -rf /var/lib/apt/lists/*
COPY --from=hd-test /out/sing-box /usr/local/bin/sing-box
COPY NOTICE /usr/share/doc/vowifid/NOTICE
USER vowifid
RUN vowifid -version | grep -F 'pcsc=true amr-nb=true amr-wb=true' && sing-box version

# Retain the small default target and its existing dependency set.
FROM runtime AS standard

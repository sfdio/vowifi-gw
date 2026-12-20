# syntax=docker/dockerfile:1
# Build: docker build -t vowifid .   (cgo: PC/SC + AMR-NB compiled from core/third_party/opencore-amr)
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

FROM debian:bookworm-slim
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
